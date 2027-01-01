"""The identity lane's findings: what a jwt_tool live call's record becomes.

In the shape all four of M6's finding lanes share. One forged token the application took, of one attack at one signed
token check of one origin, is
one finding. It holds the attack, the check's id and the digest of the check as signed, and what Knight's own table says
of the attack, and nothing a reply held: no token, no reply, no hash of either, no path and no canary. Every record here
is the parser's own reading of the written wrapper output (tests/fixtures/jwt_tool), so a finding is never built from a
shape this file made up.

Acronyms: Common Weakness Enumeration (CWE), JSON Web Token (JWT).
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
import yaml

import jwtline
import sealed
from knight import audit, cli, findings, parse, records, run, verifier
from opabin import needs_opa
from knight.verify import identity

ENGAGEMENT, TARGET, ADDRESS = "lab-001", "juice-shop.lab.test", "172.18.0.2"
ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "jwt_tool"
CHECK = {"id": "whoami", "target": TARGET, "scheme": "http", "port": 3000, "path": "/rest/user/whoami", "canary": "admin@lab.test"}
DIGEST = identity.check_sha256(CHECK)


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def recorded() -> list[dict[str, Any]]:
    """The parser's records of the written alg_none output, with the target the run loop adds: the first token taken."""
    return [{"target": TARGET, **r} for r in parse.jwt_tool_v1((FIXTURES / "written.jsonl").read_bytes())]


def refused(attack: str = "alg_none") -> list[dict[str, Any]]:
    """A whole run of `attack` with every forged token refused."""
    line = {**recorded()[1], "attack": attack}
    return [dict(line) for _ in range(parse.JWT_SENDS[attack])]


def jwt(run_id: str, checks: list[dict[str, Any]] | None, attack: str = "alg_none", status: str = "done", port: int = 3000,
        check: str = "whoami", digest: str = DIGEST, origin: dict[str, Any] | None = None, address: str = ADDRESS) -> dict[str, Any]:
    """One jwt_tool live call's record and call entry, as the run loop writes them; the entry."""
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET,
            "inputs": {"scheme": "http", "port": port, "attack": attack, "check": check}, "resolved_address": address}
    evidence = run.store_evidence(ENGAGEMENT, f"jwt_tool {run_id}".encode())
    held = {"scheme": "http", "port": port, "check": check, "check_sha256": digest} if origin is None else origin
    run.write_record(run.Result(status, call, evidence_sha256=evidence, jwt_checks=checks), {"origin": held})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def only() -> dict[str, Any]:
    (f,) = findings.collect(ENGAGEMENT)
    return f


# --- A taken forged token becomes a candidate. Each test failed before: no lane read jwt_checks -------------


def test_the_written_output_becomes_one_candidate_that_validates_and_that_the_judge_can_name() -> None:
    entry = jwt("j1", recorded())
    f = only()
    assert (f["lane"], f["status"], f["basis"]) == ("identity", "candidate", "observed")
    assert f["standards"] == {"type": "identity.forged_token_accepted", "attack": "alg_none", "check": "whoami", "check_sha256": DIGEST,
                              "cwe": "CWE-347", "technique": "T1550.001"}
    assert f["severity"] == {"scale": "knight-identity", "rating": "critical"}
    assert f["title"] == "The application took a forged token of the alg_none attack at token check whoami"
    # No path is stated that was not tested; the url is the origin and the path is marked cut.
    assert f["location"] == {"url": f"http://{TARGET}:3000", "scheme": "http", "host": TARGET, "port": 3000, "path": "/", "path_truncated": True,
                             "method": "GET", "param": None}
    assert f["found_by"] == {"lane": "identity", "tool": "jwt_tool", "profile": "live", "parser": "jwt_tool_v1"}
    assert [s["chain_seq"] for s in f["sources"]] == [entry["seq"]] and (f["reproduce"], f["verification"]) == ({}, None)
    assert (f["evidence_excerpt"], f["attack"]) == (None, None)
    assert findings.problems(f) == []
    # A finding the judge cannot name would read inconclusive for ever, and nobody would be told.
    assert identity.judge(f, [identity.Fresh(recorded() * 3, DIGEST, ADDRESS)]).result == "reproduced"


@pytest.mark.parametrize("attack", identity.ATTACKS)
def test_each_attack_of_the_live_profile_makes_its_own_finding_with_the_tables_words(attack: str) -> None:
    taken = refused(attack)
    taken[0]["matches_baseline"] = True
    jwt("j1", taken, attack)
    f = only()
    row = identity.table().rows[attack]
    assert (f["standards"]["attack"], f["standards"]["cwe"], f["severity"]) == (attack, row["cwe"], row["severity"])
    assert findings.problems(f) == []


def test_the_technique_is_the_live_profiles_own() -> None:
    prof = yaml.safe_load((ROOT / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8"))
    assert prof["attack"] == [findings.IDENTITY_TECHNIQUE]


def test_a_taken_token_becomes_the_same_finding_however_often_it_is_seen_and_another_check_is_another() -> None:
    first, second = jwt("j1", recorded()), jwt("j2", recorded())
    f = only()
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]]
    other = identity.check_sha256({**CHECK, "id": "admin"})
    jwt("j3", recorded(), check="admin", digest=other)
    g = next(x for x in findings.collect(ENGAGEMENT) if x["id"] != f["id"])
    assert (g["standards"]["check"], g["standards"]["check_sha256"]) == ("admin", other)


def test_a_later_source_under_another_signing_of_the_same_check_keeps_the_first_digest() -> None:
    # The check's digest names what the finding was made under; a later source adds itself and changes nothing else, so a
    # fresh call under a moved check reads inconclusive (verify/identity.py MOVED) and never proves the moved one.
    jwt("j1", recorded())
    jwt("j2", recorded(), digest=identity.check_sha256({**CHECK, "path": "/rest/other"}))
    f = only()
    assert len(f["sources"]) == 2 and f["standards"]["check_sha256"] == DIGEST


def test_an_identity_id_hashes_its_lane_and_every_part_of_its_place() -> None:
    parts = (ENGAGEMENT, TARGET, "http", 3000, "whoami", "alg_none")
    others = [("lab-002", *parts[1:]), (parts[0], "x.lab.test", *parts[2:]), (*parts[:2], "https", *parts[3:]), (*parts[:3], 3001, *parts[4:]),
              (*parts[:4], "admin", parts[5]), (*parts[:5], "null_sig")]
    ids = {findings.identity_finding_id(*p) for p in (parts, *others)}
    assert len(ids) == 7 and findings.identity_finding_id(*parts) == findings.identity_finding_id(*parts)
    assert findings.identity_finding_id(*parts) != findings.scout_finding_id(*parts[:4], "whoami")


def test_a_call_that_failed_or_had_no_token_taken_makes_no_candidate() -> None:
    jwt("j1", refused())
    jwt("j2", [])
    jwt("j3", None)
    # run.jwt_stopped keeps a stopped run's lines on purpose, a taken one among them, and the call stays
    # failed: a match in a failed call makes no finding, and the call's own reason says to run it again.
    jwt("j4", recorded()[:1], status="failed")
    assert findings.collect(ENGAGEMENT) == []


def test_no_field_of_an_identity_finding_holds_a_token_a_reply_a_path_or_a_canary() -> None:
    held = recorded()
    jwt("j1", held)
    text = json.dumps(only())
    hashes = [r[k] for r in held for k in ("response_sha256", "forged_jwt_sha256")]
    assert hashes and not [h for h in hashes if h in text]
    for word in (CHECK["path"], CHECK["canary"], "rest/user", "admin@", "matches_baseline", "response_sha256", "forged_jwt_sha256"):
        assert word not in text, word


@pytest.mark.parametrize(("origin", "words"), [
    ({"scheme": "http", "port": 3000, "check": "admin", "check_sha256": DIGEST}, "token check"),
    ({"scheme": "http", "port": 3000, "check": "whoami"}, "token check"),
    ({"scheme": "http", "port": 3000, "check": "whoami", "check_sha256": "x"}, "token check"),
    ({"scheme": "http", "port": 3001, "check": "whoami", "check_sha256": DIGEST}, "port"),
    ({"scheme": "http"}, "scheme and port"),
], ids=["another check", "no digest", "a digest of no shape", "another port", "no port"])
def test_a_record_that_does_not_say_which_check_and_origin_its_call_used_stops_the_listing(origin: dict[str, Any], words: str) -> None:
    jwt("j1", recorded(), origin=origin)
    with pytest.raises(findings.FindingError, match=words):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("change", [lambda r: r.update(attack="null_sig"), lambda r: r.update(matches_baseline="yes"), lambda r: r.update(attack=["alg_none"])],
                         ids=["another attack", "a word for a bool", "a list"])
def test_a_record_that_is_not_its_calls_attack_stops_the_listing(change: Any) -> None:
    held = recorded()
    change(held[0])
    jwt("j1", held)
    with pytest.raises(findings.FindingError, match="attack"):
        findings.collect(ENGAGEMENT)


def verified_by_hand(f: dict[str, Any], taken: int = 3, result: str = "reproduced", status: str = "verified") -> dict[str, Any]:
    """`f` as a verdict on one fresh call of three rounds would leave it, for the document's own rules."""
    calls = [{"chain_seq": 102, "run_id": "v1", "evidence_sha256": "2" * 64}]
    reason = identity.REPRODUCED
    return {**copy.deepcopy(f), "status": status,
            "reproduce": {"lane": "identity", "tool": "jwt_tool", "profile": "live", **calls[-1], "replays": calls, "taken": taken,
                          "check_sha256": f["standards"]["check_sha256"], "criteria_sha256": "a" * 64},
            "verification": {"result": result, "by": dict(findings.VERIFIER), "time": "2026-12-25T00:00:00Z", "chain_seq": 110, "evidence_sha256": "2" * 64,
                             "reason": reason}}


BROKEN = {
    "another severity": lambda f: f["severity"].update(rating="high"),
    "another scale": lambda f: f["severity"].update(scale="cvss"),
    "another weakness": lambda f: f["standards"].update(cwe="CWE-287"),
    "another technique": lambda f: f["standards"].update(technique="T1078"),
    "an attack of no profile": lambda f: f["standards"].update(attack="key_confusion"),
    "a digest of no shape": lambda f: f["standards"].update(check_sha256="x"),
    "a tool that finds no identity finding": lambda f: f["found_by"].update(tool="nmap"),
    "another parser": lambda f: f["found_by"].update(parser="nmap_xml_v1"),
    "a url of another port": lambda f: f["location"].update(url=f"http://{TARGET}:8080/"),
    "the check's path": lambda f: f["location"].update(path="/rest/user/whoami", url=f"http://{TARGET}:3000/rest/user/whoami"),
    "a url with a path": lambda f: f["location"].update(url=f"http://{TARGET}:3000/"),
    "a path not marked cut": lambda f: f["location"].update(path_truncated=False),
    "derived": lambda f: f.update(basis="derived"),
    "a hash of a reply": lambda f: f["standards"].update(response_sha256="a" * 64),
    "verified on two of three": lambda f: f["reproduce"].update(taken=2),
    "a verdict that drops it": lambda f: (f.update(status="dropped"), f["verification"].update(result="not_reproduced"), f["reproduce"].update(taken=0)),
    "dropped though one was taken": lambda f: (f.update(status="dropped"), f["verification"].update(result="not_reproduced"), f["reproduce"].update(taken=1)),
    "fresh calls under another check": lambda f: f["reproduce"].update(check_sha256="b" * 64),
    "no fresh call": lambda f: f["reproduce"].update(replays=[]),
    "two fresh calls": lambda f: f["reproduce"].update(replays=[{**f["reproduce"]["replays"][0], "chain_seq": 101}, *f["reproduce"]["replays"]]),
    "a last call that is not the block's": lambda f: f["reproduce"].update(chain_seq=101),
    "another profile's fresh calls": lambda f: f["reproduce"].update(profile="offline"),
    "a verdict before its last call": lambda f: f["verification"].update(chain_seq=102),
    "another call's evidence": lambda f: f["verification"].update(evidence_sha256="1" * 64),
    "a source after the fresh call": lambda f: f["sources"].append({**f["sources"][0], "chain_seq": 105}),
    "no fresh calls": lambda f: f.update(reproduce={}),
}


@pytest.mark.parametrize("broken", BROKEN)
def test_a_document_that_breaks_a_rule_of_the_lane_is_named(broken: str) -> None:
    jwt("j1", recorded())
    sound = verified_by_hand(only())
    assert findings.problems(sound) == []
    BROKEN[broken](sound)
    assert findings.problems(sound), broken


def test_the_listing_names_the_attack_the_check_and_the_tables_severity() -> None:
    jwt("j1", recorded())
    f = only()
    first, second = findings.LANES["identity"].listing(f)
    assert first == f"{f['id']}  candidate {'identity':<28} The application took a forged token of the alg_none attack at token check whoami"
    assert second.strip() == f"http://{TARGET}:3000  severity critical on Knight's identity scale  CWE-347, T1550.001  seen in 1 record"
    third = findings.LANES["identity"].listing(verified_by_hand(f))[2]
    assert third.strip() == "reproduced by knight verify in entry 110, 3 of 3 rounds of one fresh call, seconds apart, had a forged token taken, entry 102"


def test_version_18_is_the_first_to_read_an_identity_finding_and_the_listing_does() -> None:
    from knight import report

    jwt("j1", recorded())
    assert len(findings.collect(ENGAGEMENT)) == 1
    for renderer in report.RENDERERS:
        assert len(findings.collect(ENGAGEMENT, without=report.left_out(renderer))) == (renderer in ("knight.report/19", "knight.report/20")), renderer


def test_a_stopped_call_with_a_taken_token_says_to_run_it_again() -> None:
    # The call stays failed and makes no finding, and its reason says why and what to do.
    assert "a forged token was taken before it stopped; run it again for a finding" in run.JWT_TAKEN_STOPPED


# --- One fresh live call of three rounds, and the verdict -----------------------------------------------------
# The verdicts here are the entries verifier._append writes, judged again when the chain is read
# (findings._identity_judged_again). Each test failed before: the row refused to judge a verdict at all.


def verdict(f: dict[str, Any], fresh: list[dict[str, Any]], kind: str | None = None, **change: Any) -> dict[str, Any]:
    """The verdict entry knight verify writes for `f` on the call entries `fresh`, but for what `change` states."""
    bodies = [records.open(ENGAGEMENT).read_record(e["data"]) for e in fresh]
    got = findings._identity_judge(f, bodies)
    last = fresh[-1]["data"]
    data = {"finding": f["id"], "replay_entry": fresh[-1]["seq"], "run_id": last["run_id"], "record": last["record"], "record_sha256": last["record_sha256"],
            "evidence_sha256": last["evidence_sha256"], "source_entries": [s["chain_seq"] for s in f["sources"]], "taken": got.taken,
            "check_sha256": got.check_sha256, "result": got.result, "reason": got.reason, "table_sha256": identity.table().sha256,
            "by": dict(findings.VERIFIER), "replay_entries": [e["seq"] for e in fresh], **change}
    kinds = {result: name for name, result in findings.VERDICTS.items()}
    return audit.append(ENGAGEMENT, kind or kinds[data["result"]], data)


def by_id(fid: str) -> dict[str, Any]:
    return next(f for f in findings.collect(ENGAGEMENT) if f["id"] == fid)


def rounds(*taken: bool, attack: str = "alg_none") -> list[dict[str, Any]]:
    """Three rounds of `attack` as one fresh call's records: round n has its first token taken when taken[n]."""
    out = []
    for took in taken:
        held = refused(attack)
        held[0]["matches_baseline"] = took
        out += held
    return out


def fresh(*taken: bool, **change: Any) -> dict[str, Any]:
    """One fresh live call of three rounds, signed, as knight verify makes it; its call entry."""
    return jwt("v1", rounds(*taken, attack=change.get("attack", "alg_none")), **change)


def test_one_fresh_call_whose_three_rounds_each_have_a_token_taken_verifies_it() -> None:
    jwt("j1", recorded())
    f = only()
    call = fresh(True, True, True)
    entry = verdict(f, [call])
    got = by_id(f["id"])
    assert got["status"] == "verified" and findings.problems(got) == []
    assert [r["chain_seq"] for r in got["reproduce"]["replays"]] == [call["seq"]] and got["reproduce"]["taken"] == 3
    assert got["reproduce"]["check_sha256"] == DIGEST
    assert (got["verification"]["result"], got["verification"]["chain_seq"], got["verification"]["reason"]) == ("reproduced", entry["seq"], identity.REPRODUCED)
    assert findings.LANES["identity"].replay_seqs(got, "any") == [call["seq"]]


def test_every_forged_token_refused_in_three_rounds_is_said_and_moves_nothing() -> None:
    # The live profile is exploit class, so no fresh call drops a finding; the tester closes it.
    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(False, False, False)])
    assert (entry["kind"], entry["data"]["reason"], entry["data"]["taken"]) == ("finding_replay_inconclusive", identity.REFUSED, 0)
    assert (by_id(f["id"])["status"], by_id(f["id"])["reproduce"]) == ("candidate", {})


def test_a_dropped_verdict_on_an_identity_finding_is_forged_whatever_the_call_shows() -> None:
    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(False, False, False)], "finding_dropped", result="not_reproduced")
    with pytest.raises(findings.FindingError, match="no verdict drops an identity finding") as raised:
        findings.collect(ENGAGEMENT)
    assert str(raised.value).startswith(f"audit entry {entry['seq']}, a finding_dropped verdict for finding {f['id']},")


def test_one_round_of_three_is_inconclusive_and_moves_nothing() -> None:
    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(False, True, False)])
    assert (entry["kind"], entry["data"]["taken"]) == ("finding_replay_inconclusive", 1) and by_id(f["id"])["status"] == "candidate"


def test_three_rounds_taken_at_another_address_verify_and_none_taken_there_moves_nothing() -> None:
    # The judge counts first, so three of three taken at a name's second address verify;
    # every token refused there says nothing of where the finding was last seen.
    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(False, False, False, address="172.18.0.9")])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", identity.ELSEWHERE)
    assert by_id(f["id"])["status"] == "candidate"
    verdict(by_id(f["id"]), [fresh(True, True, True, address="172.18.0.9")])
    assert by_id(f["id"])["status"] == "verified"


def test_an_ipv4_mapped_spelling_of_the_same_address_is_the_same_address() -> None:
    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(False, False, False, address=f"::ffff:{ADDRESS}")])
    assert entry["data"]["reason"] == identity.REFUSED


def test_a_call_under_a_moved_check_moves_nothing_and_says_the_way_out() -> None:
    jwt("j1", recorded())
    f = only()
    moved = identity.check_sha256({**CHECK, "path": "/rest/other"})
    entry = verdict(f, [fresh(True, True, True, digest=moved)])
    assert (entry["kind"], entry["data"]["reason"]) == ("finding_replay_inconclusive", identity.MOVED)
    assert "makes a new finding" in identity.MOVED


def test_an_inconclusive_verdict_on_a_call_that_failed_or_never_ran_moves_nothing_and_stops_no_listing() -> None:
    jwt("j1", recorded())
    f = only()
    failed = jwt("v1", None, status="failed")
    held = {"result": "inconclusive", "taken": None, "check_sha256": DIGEST, "reason": "fresh live call 1 of 1 was failed"}
    verdict(f, [failed], "finding_replay_inconclusive", **held)
    verdict(f, [failed], "finding_replay_inconclusive", **held, replay_entry=None, replay_entries=[])
    assert by_id(f["id"])["status"] == "candidate"


FORGED = {
    "a verdict the call does not bear out": lambda f, e: {"result": "inconclusive", "reason": identity.SOME, "taken": 1},
    "another count": lambda f, e: {"taken": 2},
    "another reason": lambda f, e: {"reason": "looked at by hand"},
    "a table that is no hash": lambda f, e: {"table_sha256": "0" * 63},
    "another table and another last call": lambda f, e: {"table_sha256": "0" * 64, "replay_entry": e[0] - 1},
    "another table and another record": lambda f, e: {"table_sha256": "0" * 64, "record_sha256": "0" * 64},
    "another table and no source": lambda f, e: {"table_sha256": "0" * 64, "source_entries": []},
    "another check digest": lambda f, e: {"check_sha256": "0" * 64},
    "two calls": lambda f, e: {"replay_entries": [e[0] - 1, e[0]]},
    "the finding's own source as the fresh call": lambda f, e: {"replay_entries": [f["sources"][0]["chain_seq"]], "replay_entry": f["sources"][0]["chain_seq"]},
    "another last call": lambda f, e: {"replay_entry": e[0] - 1},
    "another record": lambda f, e: {"record_sha256": "0" * 64},
    "somebody else's word": lambda f, e: {"by": {"kind": "tester", "name": "somebody"}},
    "no source": lambda f, e: {"source_entries": []},
    "no list of calls": lambda f, e: {"replay_entries": None},
}


@pytest.mark.parametrize("forged", FORGED)
def test_a_verdict_that_does_not_hold_when_judged_again_stops_the_listing(forged: str) -> None:
    jwt("j1", recorded())
    f = only()
    jwt("x1", refused())
    call = fresh(True, True, True)
    change = FORGED[forged](f, [call["seq"]])
    entry = verdict(f, [call], **change)
    with pytest.raises(findings.FindingError) as raised:
        findings.collect(ENGAGEMENT)
    assert str(raised.value).startswith(f"audit entry {entry['seq']}, a {entry['kind']} verdict for finding {f['id']},"), raised.value


@pytest.mark.parametrize("where", [{"port": 8080}, {"check": "admin"}, {"attack": "null_sig"}], ids=["port", "check", "attack"])
def test_a_verdict_may_not_rest_on_a_call_that_asked_somewhere_or_something_else(where: dict[str, Any]) -> None:
    jwt("j1", recorded())
    f = only()
    call = fresh(True, True, True, **where)
    verdict(f, [call], "finding_replayed", result="reproduced", reason=identity.REPRODUCED, taken=3)
    with pytest.raises(findings.FindingError, match="another origin, check or attack than the finding's"):
        findings.collect(ENGAGEMENT)


def test_a_verdict_older_than_a_taken_token_it_did_not_judge_is_stale_and_not_forged() -> None:
    jwt("j1", recorded())
    f = only()
    jwt("j2", recorded())
    verdict(f, [fresh(True, True, True)])
    assert by_id(f["id"])["status"] == "candidate"


def test_only_a_later_call_of_the_same_origin_check_and_attack_holds_a_verdict_back() -> None:
    jwt("j1", recorded())
    f = only()
    last = jwt("v1", refused())
    row, read = findings.LANES["identity"], records.open(ENGAGEMENT).read_record
    jwt("j2", recorded(), port=8080)
    jwt("j3", recorded(), check="admin", digest=identity.check_sha256({**CHECK, "id": "admin"}))
    jwt("j4", refused("null_sig"), "null_sig")
    jwt("j5", None, status="failed")
    assert row.reported_after(f, last["seq"], audit.entries(ENGAGEMENT), read) is None
    assert row.reported_after(f, last["seq"], audit.entries(ENGAGEMENT), None) == last["seq"] + 1
    same = jwt("j6", refused())
    assert row.reported_after(f, last["seq"], audit.entries(ENGAGEMENT), read) == same["seq"]


def test_the_fresh_call_asks_what_the_source_asked_in_three_rounds() -> None:
    jwt("j1", recorded())
    f = only()
    part = findings.LANES["identity"].verify
    assert part.inputs(part.group(f), f, 1) == {"scheme": "http", "port": 3000, "check": "whoami", "attack": "alg_none", "rounds": "3"}
    assert (part.calls, part.family(f)) == (1, None)
    assert findings.LANES["identity"].replayable(f) is None


def test_the_identity_printers_name_the_call_and_why_a_candidate_is_one() -> None:
    from knight import report

    def text(lines: list[Any]) -> str:
        return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)

    jwt("j1", recorded())
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    assert "attack alg_none at token check whoami, severity critical on Knight's identity scale, CWE-347, T1550.001" in text(report.identity_section10(chain, f, "any"))
    assert "has made no fresh live call for it" in text(report.identity_section6(chain, [f], {}, "any")[0])
    # A verdict with every token refused says so on the candidate's line, for the person who closes it.
    verdict(f, [fresh(False, False, False)])
    chain = report._Chain(audit.entries(ENGAGEMENT))
    said = text(report.identity_section6(chain, [by_id(f["id"])], findings.lifecycle(ENGAGEMENT), "any")[0])
    assert "every forged token of the attack was refused in each of the three rounds" in said and "a person closes the finding" in said
    assert identity.REJECTED in said
    # A miss at another address is no ground to close the finding, and the line says why.
    verdict(by_id(f["id"]), [fresh(False, False, False, address="172.18.0.9")])
    chain = report._Chain(audit.entries(ENGAGEMENT))
    said = text(report.identity_section6(chain, [by_id(f["id"])], findings.lifecycle(ENGAGEMENT), "any")[0])
    assert "a person closes" not in said and "reached another address than the finding was last seen at" in said, said
    assert "run knight verify again" in said and "until the tester closes it" not in said, said
    # Three rounds answered 429 are no refusal, and the line says so.
    busy_rounds = rounds(False, False, False)
    for r in busy_rounds:
        r["status"] = 429
    verdict(by_id(f["id"]), [jwt("v1", busy_rounds)])
    chain = report._Chain(audit.entries(ENGAGEMENT))
    said = text(report.identity_section6(chain, [by_id(f["id"])], findings.lifecycle(ENGAGEMENT), "any")[0])
    assert "busy or broken" in said and "a person" not in said and "run knight verify again" in said, said
    verdict(by_id(f["id"]), [fresh(True, True, True)])
    got, chain = by_id(f["id"]), report._Chain(audit.entries(ENGAGEMENT))
    said = text(report.identity_section4(chain, got, {}, "any"))
    assert "3 of the 3 rounds of the fresh call had a forged token taken" in said and "Fresh call 1 of 1" in said and "seconds apart" in said


def test_a_rejections_reason_stands_in_a_line_the_shareable_copy_never_holds(monkeypatch: pytest.MonkeyPatch) -> None:
    from knight import report

    jwt("j1", recorded())
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    typed = {"seq": f["sources"][0]["chain_seq"], "data": {"reason": "asked jane@corp.example"}}
    monkeypatch.setattr(findings, "standing_no", lambda f, entries, aside: typed)
    lines, _ = report.identity_section6(chain, [{**f, "status": "dropped"}], {}, "any")
    held = [line for line in lines if "jane@corp.example" in "".join(p if isinstance(p, str) else p.text for p in line.parts)]
    assert len(lines) == 2 and len(held) == 1 and held[0].full_only


def test_an_identity_finding_is_never_retested() -> None:
    jwt("j1", recorded())
    f = only()
    verdict(f, [fresh(True, True, True)])
    with pytest.raises(verifier.VerifierError, match="only web findings are retested"):
        verifier.plan_retest(ENGAGEMENT, [f["id"]], {"engagement": ENGAGEMENT})


def test_todays_report_prints_an_identity_finding_and_one_that_left_it_out_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from knight import report

    jwt("j1", refused())
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    jwt("j2", recorded())
    assert report.unprinted(ENGAGEMENT, report.RENDERER) is None
    # A renderer that left the lane out would be refused, and the refusal names the lane.
    with monkeypatch.context() as patch:
        patch.setattr(report, "NO_LATER_LANES", report.RENDERERS)
        said = report.unprinted(ENGAGEMENT, report.RENDERER)
    assert said is not None and "of lane identity, which this version of Knight does not print" in said


# --- knight verify itself, through the gate, the run loop and the real token store ------------------------


@needs_opa
def test_knight_verify_makes_one_signed_fresh_call_of_three_rounds_and_verifies_the_finding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    """A token is spent when its call commits and the slot holds one, so three fresh calls could never all
    run. One signed call that sends the attack in three rounds after one baseline and one control.
    Failed before: knight verify made three calls, and the second and third found no token."""
    import copy as copy_

    from knight import toolkey
    from test_run import JWT_LIVE_CALL, JWT_OPERATOR_TOKEN, JWT_WRITTEN, _jwt_scope, _net_rows, _two_daemons

    _lanes, net, _sock = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    sent: list[str] = []

    def answer(r: Any) -> bytes:
        rounds = r.argv[r.argv.index("--rounds") + 1]
        sent.append(rounds)
        return JWT_WRITTEN.read_bytes() * int(rounds)

    net.answers["jwt_tool.live"] = answer
    lifted = {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use", "off_plan"]}}
    verified, public = _jwt_scope(tmp_path, "v", **lifted)
    toolkey.add(ENGAGEMENT, "jwt_tool", TARGET, bytearray(JWT_OPERATOR_TOKEN), verified)
    assert run.execute(copy_.deepcopy(JWT_LIVE_CALL), verified, public).status == "done"
    f = only()
    # One token more, for the one fresh call; the store stays as strict as it is (one in the slot).
    toolkey.add(ENGAGEMENT, "jwt_tool", TARGET, bytearray(JWT_OPERATOR_TOKEN), verified)
    argv = ["verify", ENGAGEMENT, "--scope", str(tmp_path / "v.yaml"), "--pub", str(public), "--run-id", "v1", "--workers", "1"]
    assert cli.main([*argv, "--emit-calls", str(tmp_path / "calls")]) == 0
    (path,) = sorted((tmp_path / "calls").iterdir())
    held = json.loads(path.read_text())
    assert (held["tool"], held["profile"], held["inputs"]) == ("jwt_tool", "live", {"scheme": "http", "port": 3000, "check": "whoami", "attack": "alg_none", "rounds": "3"})
    signed = tmp_path / "approvals"
    signed.mkdir()
    assert cli.main(["approve", "--scope", str(tmp_path / "v.yaml"), "--key", str(tmp_path / "v.key"), "--pub", str(public), "--call", str(path),
                     "--out", str(signed / path.name)]) == 0
    capsys.readouterr()
    code = cli.main([*argv, "--approvals", str(signed)])
    out = capsys.readouterr().out
    assert (code, sent) == (0, ["1", "3"]) and "1 reproduced, 0 not reproduced, 0 inconclusive" in out, out
    assert by_id(f["id"])["status"] == "verified" and findings.problems(by_id(f["id"])) == []


def test_limitations_and_the_page_say_what_an_identity_finding_does_not_say_and_which_report_is_the_first_to_print_one() -> None:
    # Failed before: no row named the identity finding, and the lab row said Knight makes
    # no finding of a taken token.
    from test_limitations import PLAIN_WORDS

    lines = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    rows = {line.split(" | ")[0].removeprefix("| "): line for line in lines if line.startswith("| ")}
    for gap, phrases in {
            "A report an older Knight wrote leaves five lanes out": ("`knight ci`", "`report.unprinted`", "rather than leave it out in silence", "reads as it was written", "identity"),
            "An identity finding says that a forged token was taken, and little more": (
                "critical on Knight's identity scale", "CWE-347", "names the origin and not the path", "shows its canary to anyone", "`open_page`",
                "ended as failed makes no finding", "one fresh live call, signed", "seconds apart", "one look at one time and not three",
                "at whatever address", "within the wrapper's own 110 seconds fails the call", "`canary_in_token`", "is not told apart from a sound one", "no later call brings back a finding a person rejected", "busy or broken", "read the page before the signing", "last seen at", "never drops a finding", "a person closes the finding",
                "another signing of the check", "is never retested")}.items():
        assert rows[gap].count(" | ") == 2 and not [p for p in phrases if p not in rows[gap]], gap
        assert not PLAIN_WORDS.search(rows[gap]), (gap, PLAIN_WORDS.search(rows[gap]))
    page = (ROOT / "docs" / "tools" / "identity.md").read_text(encoding="utf-8")
    for phrase in ("**The identity finding.**", "`knight-identity`", "the tester closes the finding",
                   "at the address the finding was last seen at", "The report prints the lane from `knight.report/19` on", "three rounds, seconds apart",
                   "takes a new id, which makes a new finding"):
        assert phrase in page, phrase


def test_the_scope_page_says_the_way_out_for_a_corrected_check() -> None:
    # Failed before: nothing said a corrected path or canary under one id strands its finding.
    page = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8")
    assert "give the corrected check a new `id`, which makes a new finding, and close the old one by hand" in page


# --- A signing key that is a word of the public list becomes a candidate a person closes -----------------------
# The offline profile's record holds an algorithm and found, and nothing else, so its finding does too. Each
# test failed before: no lane read jwt_keys, and no finding had the type identity.weak_signing_key.

FOUND_WORD = "zq-Found9word"


def key_line(alg: str = "HS256", found: bool = True) -> list[dict[str, Any]]:
    """The parser's own record of one offline line, with the target the run loop adds."""
    return [{"target": TARGET, **r} for r in parse.jwt_offline_v1(jwtline.line(alg, FOUND_WORD if found else None))]


def offline(run_id: str, keys: Any, status: str = "done", target: str = TARGET, profile: str = "offline") -> dict[str, Any]:
    """One jwt_tool offline call's record and call entry, as the run loop writes them, the found word in its sealed evidence."""
    sealed.key(ENGAGEMENT)
    call = {"engagement": ENGAGEMENT, "run_id": run_id, "lane": "identity", "tool": "jwt_tool", "profile": profile, "target": target,
            "inputs": {"list": "common"}, "resolved_address": ADDRESS}
    evidence = run.store_evidence(ENGAGEMENT, jwtline.line("HS256", FOUND_WORD, salt=hashlib.sha256(run_id.encode()).hexdigest()))
    run.write_record(run.Result(status, call, evidence_sha256=evidence, jwt_keys=keys), {})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


def test_a_found_word_becomes_one_critical_candidate_that_says_the_algorithm_alone() -> None:
    entry = offline("o1", key_line())
    f = only()
    assert (f["lane"], f["status"], f["basis"]) == ("identity", "candidate", "derived")
    assert f["standards"] == {"type": "identity.weak_signing_key", "alg": "HS256", "cwe": "CWE-521"}
    assert f["severity"] == {"scale": "knight-identity", "rating": "critical"}
    assert f["title"] == "The signing key of an HS256 token is empty or a word of a public word list"
    # The call sent nothing, so the finding names the signed target and no origin, path or method.
    assert f["target"] == TARGET
    assert f["location"] == {"url": None, "scheme": None, "host": TARGET, "port": None, "path": None, "path_truncated": False, "method": None, "param": None}
    assert f["found_by"] == {"lane": "identity", "tool": "jwt_tool", "profile": "offline", "parser": "jwt_offline_v1"}
    assert [s["chain_seq"] for s in f["sources"]] == [entry["seq"]] and (f["reproduce"], f["verification"]) == ({}, None)
    assert (f["evidence_excerpt"], f["attack"]) == (None, None)
    assert findings.problems(f) == []


def test_the_finding_its_listing_and_its_report_lines_hold_no_form_of_the_word() -> None:
    from knight import report
    from test_run import _word_forms

    entry = offline("o1", key_line())
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    printed = [report.identity_section6(chain, [f], {}, "any")[0], report.identity_section10(chain, f, "any")]
    said = json.dumps(f) + "".join(findings.LANES["identity"].listing(f)) + repr(printed)
    assert [form for form in _word_forms(FOUND_WORD) if form.lower() in said.lower()] == []
    # The control: the word is in the evidence the finding's one source names.
    (source,) = f["sources"]
    assert source["evidence_sha256"] == entry["data"]["evidence_sha256"]
    assert FOUND_WORD.encode() in sealed.evidence_bytes(ENGAGEMENT, source["evidence_sha256"])


@pytest.mark.parametrize("alg", parse.JWT_OFFLINE_HMAC)
def test_each_algorithm_that_takes_a_word_makes_its_own_finding(alg: str) -> None:
    offline("o1", key_line(alg))
    f = only()
    assert (f["standards"]["alg"], f["id"]) == (alg, findings.identity_key_finding_id(ENGAGEMENT, TARGET, alg)) and findings.problems(f) == []
    assert len({findings.identity_key_finding_id(ENGAGEMENT, TARGET, a) for a in parse.JWT_OFFLINE_HMAC}) == 3


def test_the_empty_key_makes_the_same_candidate_as_a_word() -> None:
    # The record says found and no more, so the finding says empty or a word of the list.
    keys = [{"target": TARGET, **r} for r in parse.jwt_offline_v1(jwtline.line("HS256", ""))]
    offline("o1", keys)
    f = only()
    assert run.JWT_KEY_LINES[True].endswith("; see knight findings")
    assert keys[0]["found"] is True and f["id"] == findings.identity_key_finding_id(ENGAGEMENT, TARGET, "HS256") and findings.problems(f) == []


def test_a_word_not_found_or_a_call_that_stopped_makes_no_candidate() -> None:
    offline("o1", key_line(found=False))
    offline("o2", key_line("none", found=False))
    offline("o3", None, status="failed")
    offline("o4", key_line(), status="failed")
    assert findings.collect(ENGAGEMENT) == []


def test_a_second_run_adds_its_source_and_another_algorithm_or_target_is_another_finding() -> None:
    first, second = offline("o1", key_line()), offline("o2", key_line())
    f = only()
    assert [s["chain_seq"] for s in f["sources"]] == [first["seq"], second["seq"]] and findings.problems(f) == []
    offline("o3", key_line("HS512"))
    offline("o4", key_line(), target="idp.lab.test")
    assert len({g["id"] for g in findings.collect(ENGAGEMENT)}) == 3


@pytest.mark.parametrize("keys", [
    [], key_line() * 2, {"alg": "HS256", "found": True}, [FOUND_WORD], [{"alg": FOUND_WORD, "found": True}], [{"alg": "HS256", "found": FOUND_WORD}],
    [{"alg": "HS256", "found": 1}], [{"alg": ["HS256"], "found": True}], [{"alg": "none", "found": True}], [{"found": True}],
    [{"alg": "none", "found": False}], [{"alg": "other", "found": False}], [{"alg": "HS256", "found": None}],
], ids=["none", "two", "no-list", "a-text", "a-word-as-algorithm", "a-word-as-found", "a-number", "a-list-as-algorithm", "no-word-algorithm", "no-algorithm",
        "not-found-under-none", "not-found-under-other", "nothing-tried-under-hs256"])
def test_an_offline_record_of_another_shape_stops_the_listing_and_repeats_nothing_it_holds(keys: Any) -> None:
    offline("o1", keys)
    with pytest.raises(findings.FindingError, match="jwt_tool offline") as raised:
        findings.collect(ENGAGEMENT)
    assert FOUND_WORD not in str(raised.value)


def test_a_live_record_filed_as_an_offline_one_makes_no_weak_key_finding() -> None:
    offline("o1", key_line(), profile="live")
    with pytest.raises(findings.FindingError, match="comes from jwt_tool's offline profile"):
        findings.collect(ENGAGEMENT)


def test_the_two_identity_findings_stand_side_by_side_and_neither_moves_the_other() -> None:
    jwt("j1", recorded())
    alone = only()
    offline("o1", key_line())
    both = {f["standards"]["type"]: f for f in findings.collect(ENGAGEMENT)}
    assert set(both) == {identity.TYPE, identity.WEAK_KEY_TYPE} and both[identity.TYPE] == alone
    # An offline call is no fresh call of the forged token finding, whose verdict still holds after one.
    verdict(alone, [fresh(True, True, True)])
    offline("o2", key_line())
    assert by_id(alone["id"])["status"] == "verified" and by_id(both[identity.WEAK_KEY_TYPE]["id"])["status"] == "candidate"


# The finding's id holds the target and the algorithm alone, so its rejection reaches past one application.
STANDS = "A rejection stands for every application on this target that signs with this algorithm."


def test_no_call_and_no_verdict_judges_a_weak_key_and_the_listing_says_a_person_closes_it() -> None:
    offline("o1", key_line())
    f = only()
    row = findings.LANES["identity"]
    why = row.replayable(f)
    assert why is not None and why.startswith(f"finding {f['id']}: no verdict judges a weak signing key") and why.endswith(f"a person closes it. {STANDS} {identity.REJECTED}")
    assert identity.judge(f, [identity.Fresh(recorded() * 3, DIGEST, ADDRESS)]).result == "inconclusive"
    first, second, third = row.listing(f)
    assert first == f"{f['id']}  candidate {'identity':<28} The signing key of an HS256 token is empty or a word of a public word list"
    assert second.strip() == f"{TARGET}, found offline  severity critical on Knight's identity scale  CWE-521  seen in 1 record"
    assert third.strip() == f"the key is empty or one of the 129 common words tried and lies in the sealed evidence alone; {findings.IDENTITY_KEY_CLOSES}"


@pytest.mark.parametrize("kind", findings.VERDICTS)
def test_a_verdict_entry_on_a_weak_key_is_forged_whatever_it_says(kind: str) -> None:
    offline("o1", key_line())
    f = only()
    call = fresh(True, True, True)
    entry = verdict(f, [call], kind, result=findings.VERDICTS[kind])
    with pytest.raises(findings.FindingError, match="a person closes it") as raised:
        findings.collect(ENGAGEMENT)
    assert str(raised.value).startswith(f"audit entry {entry['seq']}, a {kind} verdict for finding {f['id']},")


def test_only_a_later_offline_call_of_the_target_may_have_reported_a_weak_key_again() -> None:
    first = offline("o1", key_line())
    f = only()
    row, read = findings.LANES["identity"], records.open(ENGAGEMENT).read_record
    jwt("j1", recorded())
    offline("o2", None, status="failed")
    offline("o3", key_line(), target="idp.lab.test")
    assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), read) is None
    later = offline("o4", key_line(found=False))
    for reader in (read, None):
        assert row.reported_after(f, first["seq"], audit.entries(ENGAGEMENT), reader) == later["seq"]


def _printed(f: dict[str, Any]) -> str:
    """Report section 6 for one finding, both tiers' lines, as one text."""
    from knight import report

    lines = report.identity_section6(report._Chain(audit.entries(ENGAGEMENT)), [f], {}, "any")[0]
    return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)


def test_the_testers_signed_rejection_closes_a_weak_key(tmp_path: Path) -> None:
    from knight import scope
    from test_run import _jwt_scope

    verified, public = _jwt_scope(tmp_path, "close")
    offline("o1", key_line())
    f = only()
    findings.reject(ENGAGEMENT, f["id"], "the key was changed", "operator-1", tmp_path / "close.key", public, verified_scope=scope.verify(tmp_path / "close.yaml", public))
    (g,) = findings.collect(ENGAGEMENT, public_key=public)
    assert (g["status"], g["verification"]["result"], g["reproduce"]) == ("dropped", "rejected", {}) and findings.problems(g) == []
    assert "rejected by" in findings.LANES["identity"].listing(g)[2]
    # A later call that finds a word again adds its source, and the finding stays closed (docs/engineering/known-gaps.md says so).
    # The listing and the report say so in a line of their own. Failed before: neither said a word of it.
    row, more = findings.LANES["identity"], "found again after the rejection"
    assert more not in " ".join(row.listing(g)) and more not in _printed(g)
    offline("o2", key_line(found=False))
    offline("o3", key_line("none", found=False))
    (same,) = findings.collect(ENGAGEMENT, public_key=public)
    assert more not in " ".join(row.listing(same)) and more not in _printed(same)
    entry = offline("o4", key_line())
    (again,) = findings.collect(ENGAGEMENT, public_key=public)
    assert (again["status"], len(again["sources"])) == ("dropped", 2) and findings.problems(again) == []
    want = findings.IDENTITY_KEY_AGAIN.format(seq=entry["seq"])
    # The likeliest cause is said first: nobody changed the key.
    assert "it may be the same key, never changed, a second application's, or a key that was changed" in want
    assert more in want and row.listing(again)[3].strip() == want and len(row.listing(again)) == 4
    assert _printed(again).endswith(f"Finding {f['id']}: {want}.") and FOUND_WORD not in _printed(again)


WEAK_BROKEN = {
    "another severity": lambda f: f["severity"].update(rating="high"),
    "another weakness": lambda f: f["standards"].update(cwe="CWE-347"),
    "an algorithm that takes no word": lambda f: f["standards"].update(alg="none"),
    "the algorithm of another finding": lambda f: f["standards"].update(alg="HS512"),
    "the word": lambda f: f["standards"].update(word=FOUND_WORD),
    "a hash of the word": lambda f: f["standards"].update(word_sha256=hashlib.sha256(FOUND_WORD.encode()).hexdigest()),
    "the word in its title": lambda f: f.update(title=f"The signing key is {FOUND_WORD}"),
    "the word in its excerpt": lambda f: f.update(evidence_excerpt=FOUND_WORD),
    "the word in its reproduce block": lambda f: f.update(reproduce={"word": FOUND_WORD}),
    "observed": lambda f: f.update(basis="observed"),
    "the live profile": lambda f: f["found_by"].update(profile="live"),
    "the live parser": lambda f: f["found_by"].update(parser="jwt_tool_v1"),
    "an origin": lambda f: f["location"].update(url=f"http://{TARGET}:3000/", scheme="http", port=3000, path="/", method="GET"),
    "another host": lambda f: f["location"].update(host="other.lab.test"),
    "another id": lambda f: f.update(id="F-" + "0" * 24),
    "verified": lambda f: f.update(status="verified"),
    "dropped by nobody": lambda f: f.update(status="dropped"),
}


@pytest.mark.parametrize("broken", WEAK_BROKEN)
def test_a_weak_key_document_that_breaks_a_rule_is_named(broken: str) -> None:
    offline("o1", key_line())
    f = only()
    assert findings.problems(f) == []
    WEAK_BROKEN[broken](f)
    assert findings.problems(f), broken


@pytest.mark.parametrize("key", ["url", "scheme", "port", "path", "method"])
def test_no_other_finding_may_leave_out_a_part_of_its_place(key: str) -> None:
    # The schema takes a null there for a weak signing key alone; a forged token finding with one is refused, as before.
    jwt("j1", recorded())
    f = only()
    assert findings.problems(f) == []
    f["location"][key] = None
    assert f"finding.location.{key}: holds what the schema says it must not" in findings.problems(f)


def test_the_printers_name_the_target_the_algorithm_and_who_closes_a_weak_key() -> None:
    from knight import report

    def text(lines: list[Any]) -> str:
        return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)

    offline("o1", key_line())
    f = only()
    chain = report._Chain(audit.entries(ENGAGEMENT))
    said = text(report.identity_section10(chain, f, "any"))
    assert f"at {TARGET}, algorithm HS256, severity critical on Knight's identity scale, CWE-521, the key empty or one of the 129 common words tried and in the sealed evidence alone, 1 source." in said
    said = text(report.identity_section6(chain, [f], {}, "any")[0])
    assert said.startswith("Not verified: finding") and said.endswith(f" at {TARGET}: {findings.IDENTITY_KEY_CLOSES}") and STANDS in said and identity.REJECTED in said
    # Nothing in either line reads as a missing address.
    assert "None" not in said and "at ," not in said


def test_limitations_and_the_page_say_what_a_weak_key_finding_says_and_who_closes_it() -> None:
    from test_limitations import PLAIN_WORDS

    lines = (ROOT / "docs/engineering/known-gaps.md").read_text(encoding="utf-8").splitlines()
    (row,) = [line for line in lines if line.startswith("| A weak signing key finding names no address, and only a person closes it | ")]
    for phrase in ("`identity.weak_signing_key`", "CWE-521", "the algorithm and no word", "one finding for each algorithm on each target",
                   "never makes a second call", "stays a candidate", "`knight findings reject`", "stays closed when a later call finds a word again",
                   # Failed before: the row said neither.
                   STANDS, "It may stay open. Look again before you reject it, since no later call brings back a finding a person rejected.",
                   "in the listing and the report says that such a key was found again", "is not harmless to share"):
        assert phrase in row, phrase
    assert row.count(" | ") == 2 and not PLAIN_WORDS.search(row)
    page = (ROOT / "docs" / "tools" / "identity.md").read_text(encoding="utf-8")
    for phrase in ("**The weak signing key finding.**", "`identity.weak_signing_key`", "CWE-521", "no verdict judges it, and a person closes it",
                   STANDS, identity.REJECTED, "it is no harmless thing to share"):
        assert phrase in page, phrase


def test_a_missing_weak_key_finding_is_never_told_as_a_strong_key() -> None:
    # Every place that tells of the finding says how few words were tried. Failed before: none of them did.
    schema = json.loads((ROOT / "config/schemas" / "finding.schema.json").read_text(encoding="utf-8"))
    page = (ROOT / "docs" / "tools" / "identity.md").read_text(encoding="utf-8")
    few = "no sign of a strong key: 129 common words and the empty key "
    assert few in schema["$defs"]["standards_identity_key"]["description"]
    assert few in " ".join((findings._identity_key_candidates.__doc__ or "").split())
    assert "the missing finding is " + few in page
    from knight import report

    offline("o1", key_line())
    said = "".join(p if isinstance(p, str) else "" for p in report._identity_said(only()))
    assert said.endswith("the key empty or one of the 129 common words tried and in the sealed evidence alone")

# --- A verdict another table made moves nothing, and locks nothing --------------------------------------------------------


@pytest.fixture
def new_table(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Called, it changes one number of the table, one these findings do not rest on, as an update of Knight would."""
    with monkeypatch.context() as patch:
        def change() -> None:
            patch.setattr(identity, "BUSY_STATUSES", identity.BUSY_STATUSES | {425})
            identity.table.cache_clear()
        yield change
    identity.table.cache_clear()


def said(lines: list[Any]) -> str:
    return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)


def written(f: dict[str, Any], calls: list[dict[str, Any]], listing: tuple[dict[str, Any], dict[str, int]] | None = None) -> verifier.Outcome:
    """The verdict on `calls` through knight verify's own writer (verifier._append), its check before it writes included; `listing`
    is what it read of the chain, read now when not given."""
    resumed: dict[str, int] = {}
    listed = verifier._listed(ENGAGEMENT, None, resumed=resumed) if listing is None else listing[0]
    assert isinstance(listed, dict), listed
    bodies = [records.open(ENGAGEMENT).read_record(e["data"]) for e in calls]
    return verifier._append(ENGAGEMENT, f, calls[-1], findings._identity_judge(f, bodies), {}, calls, listed=listed, resumed=resumed if listing is None else listing[1])


def test_a_rejection_written_since_the_listing_still_bars_the_new_verdict(new_table: Any) -> None:
    """knight verify writes over the old table's verdict and over that very entry alone."""
    jwt("j1", recorded())
    f = only()
    verdict(f, [fresh(True, True, True)])
    new_table()
    got, resumed = by_id(f["id"]), {}
    listed = verifier._listed(ENGAGEMENT, None, resumed=resumed)
    assert isinstance(listed, dict) and resumed == {f["id"]: [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_replayed"][-1]["seq"]}
    calls = [fresh(True, True, True)]
    entry = audit.append(ENGAGEMENT, findings.REJECTED, {"finding": f["id"], "reason": "closed in another shell"})
    outcome = written(got, calls, (listed, resumed))
    assert outcome.result == "unrecorded" and f"was already moved by audit entry {entry['seq']}" in outcome.reason


def test_a_verdict_written_since_the_listing_still_bars_the_new_verdict(new_table: Any) -> None:
    """knight verify writes over the old table's verdict and over that very entry alone."""
    jwt("j1", recorded())
    f = only()
    verdict(f, [fresh(True, True, True)])
    new_table()
    got, resumed = by_id(f["id"]), {}
    listed = verifier._listed(ENGAGEMENT, None, resumed=resumed)
    assert isinstance(listed, dict) and resumed == {f["id"]: [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "finding_replayed"][-1]["seq"]}
    calls = [fresh(True, True, True)]
    entry = verdict(got, calls)
    outcome = written(got, calls, (listed, resumed))
    assert outcome.result == "unrecorded" and f"was already moved by audit entry {entry['seq']}" in outcome.reason


def test_a_verdict_another_table_made_moves_nothing_says_so_and_the_finding_is_judged_anew(new_table: Any) -> None:
    """Failed before: one changed row, and the listing stopped, with every other command of the engagement; and then knight verify's
    own writer refused the new verdict, since the old one had moved the finding."""
    from knight import report

    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(True, True, True)])
    assert by_id(f["id"])["status"] == "verified"
    new_table()
    got, life = by_id(f["id"]), findings.lifecycle(ENGAGEMENT)
    assert (got["status"], got["reproduce"], got["verification"], findings.problems(got)) == ("candidate", {}, None, [])
    assert findings.old_table(got, life[f["id"]]) == entry["seq"] and findings.old_verified(got, life[f["id"]])
    six = said(report.identity_section6(report._Chain(audit.entries(ENGAGEMENT)), [got], life, "any")[0])
    assert f"{findings.OLD_TABLE.format(seq=entry['seq'])}; {findings.VERIFY_AGAIN}." in six and "a later call reported the finding" not in six
    outcome = written(got, [fresh(True, True, True)])
    assert outcome.entry is not None, outcome.reason
    got, again = by_id(f["id"]), outcome.entry
    assert (got["status"], got["verification"]["chain_seq"], got["reproduce"]["criteria_sha256"]) == ("verified", again["seq"], identity.table().sha256)


def test_an_inconclusive_verdict_of_another_table_says_so_and_not_what_it_said_then(new_table: Any) -> None:
    from knight import report

    jwt("j1", recorded())
    f = only()
    entry = verdict(f, [fresh(False, False, False)])
    new_table()
    got, life = by_id(f["id"]), findings.lifecycle(ENGAGEMENT)
    six = said(report.identity_section6(report._Chain(audit.entries(ENGAGEMENT)), [got], life, "any")[0])
    assert findings.OLD_TABLE.format(seq=entry["seq"]) in six and "a person closes the finding" not in six
    assert not findings.old_verified(got, life[f["id"]])


def test_a_retired_attacks_older_finding_is_listed_and_knight_verify_leaves_it_to_a_person(monkeypatch: pytest.MonkeyPatch) -> None:
    """Piece 3. Failed before: there was no retired attack."""
    jwt("j1", recorded())
    monkeypatch.setattr(identity, "RETIRED", frozenset({"alg_none"}))
    f = only()
    why = findings.LANES["identity"].replayable(f)
    assert f["status"] == "candidate" and why is not None and findings.RETIRED["identity"] in why and why.endswith(identity.REJECTED)
