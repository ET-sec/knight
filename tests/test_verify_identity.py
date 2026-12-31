"""The identity judge (verify/identity.py): whether three fresh jwt_tool live calls reproduce an identity finding, and
the identity part of the criteria table it is judged by.

A jwt_tool live call's parse.jwt_tool_v1 records say, for each forged token it sent, whether the reply was the one the
operator's own token got (`matches_baseline`: a 2xx status and the signed canary). findings.py makes an identity finding
of a taken one, and knight verify makes three more calls of its target, scheme, port, check and attack. The
judge reads each call's records and the digest of the signed check each call was made under, never a token or a reply.
For a forged token a refusal is the answer: a done call proves the operator's token got the canary first. Each
fresh call goes to the address of the finding's newest source, and a finding of an exploit class profile is never
dropped by itself, so the judge has no not_reproduced. Each test below failed before: there was no identity judge and
no identity part of the table.
"""

from __future__ import annotations

import copy
import inspect
import re
from pathlib import Path

import pytest
import yaml

from knight import parse
from knight.verify import VerifyError, identity, web

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "jwt_tool"
CHECK = {"id": "whoami", "target": "juice-shop.lab.test", "scheme": "http", "port": 3000, "path": "/rest/user/whoami",
         "canary": "admin@lab.test"}
DIGEST = identity.check_sha256(CHECK)
ADDRESS, OTHER = "172.18.0.2", "172.18.0.9"


def finding(attack: str = "alg_none", digest: str = DIGEST) -> dict:
    """An identity finding of one attack at one check, in the standards shape findings.py writes."""
    return {"lane": "identity", "standards": {"type": identity.TYPE, "attack": attack, "check": "whoami", "check_sha256": digest},
            "sources": [{"chain_seq": 4, "resolved_address": OTHER}, {"chain_seq": 7, "resolved_address": ADDRESS}]}


def line(attack: str = "alg_none", taken: bool = False) -> dict:
    """One record as parse.jwt_tool_v1 writes it, with the target the run loop adds (run.jwt_stopped, the jwt_checks arm)."""
    return {"target": CHECK["target"], "attack": attack, "status": 200 if taken else 401, "bytes": 61, "matches_baseline": taken,
            "response_sha256": "a" * 64, "forged_jwt_sha256": "b" * 64, "basis": {"matches_baseline": "observed"}}


def call(attack: str = "alg_none", rounds: tuple[int, ...] = (1, 1, 1), digest: str = DIGEST, address: str = ADDRESS) -> identity.Fresh:
    """One done call of `attack` at `address` that sent the attack's tokens in three rounds, `rounds[n]` of round n's taken."""
    sends = parse.JWT_SENDS[attack]
    return identity.Fresh([line(attack, n < took) for took in rounds for n in range(sends)], digest, address)


def recorded() -> list[dict]:
    """The records parse.jwt_tool_v1 makes of the written alg_none output (tests/fixtures/jwt_tool/README.md), with the target."""
    return [{"target": CHECK["target"], **r} for r in parse.jwt_tool_v1((FIXTURES / "written.jsonl").read_bytes())]


def test_the_written_output_three_times_over_reproduces_in_one_call():
    # One of alg_none's four spellings taken in each round is enough: the server took a token it should not have.
    v = identity.judge(finding(), [identity.Fresh(recorded() * 3, DIGEST, ADDRESS)])
    assert (v.result, v.taken, v.basis, v.reason) == ("reproduced", 3, "observed", identity.REPRODUCED)
    assert v.check_sha256 == DIGEST and v.criteria_sha256 == identity.table().sha256
    assert "seconds apart in one call" in identity.REPRODUCED


@pytest.mark.parametrize("attack", identity.ATTACKS)
def test_each_attack_reproduces_and_every_token_refused_is_said_but_drops_nothing(attack):
    assert identity.judge(finding(attack), [call(attack)]).result == "reproduced"
    # Every forged token refused in each of three rounds: the server answered, and its answer was no. The
    # live profile is exploit class, so that is said and a person closes the finding; no verdict drops it.
    v = identity.judge(finding(attack), [call(attack, (0, 0, 0))])
    assert (v.result, v.taken, v.reason) == ("inconclusive", 0, identity.REFUSED)
    assert "a person closes it" in identity.REFUSED and "a request with no token did not" in identity.REFUSED
    # A person's rejection is for good, and the reason says so.
    assert identity.REFUSED.endswith("It may stay open; look again before you reject it, since no later call brings back a finding a person rejected.")


def busy(rounds_status: tuple[int, ...], taken_round: int | None = None) -> identity.Fresh:
    """One call of three alg_none rounds, every line refused with the given status, one round's first token taken if named."""
    records = []
    for n, status in enumerate(rounds_status):
        for m in range(parse.JWT_SENDS["alg_none"]):
            taken = taken_round == n and m == 0
            records.append({**line(taken=taken), "status": 200 if taken else status})
    return identity.Fresh(records, DIGEST, ADDRESS)


@pytest.mark.parametrize("statuses", [(429, 429, 429), (401, 503, 401), (408, 401, 401), (599, 401, 401)])
def test_a_busy_or_broken_service_is_never_read_as_refused(statuses):
    # 408, 429 or 5xx for a forged token is no refusal, and nothing in the words leads a person to close the finding.
    # Failed before: it read REFUSED.
    v = identity.judge(finding(), [busy(statuses)])
    assert (v.result, v.taken, v.reason) == ("inconclusive", 0, identity.BUSY)
    assert "a person" not in identity.BUSY and "run knight verify again" in identity.BUSY


def test_twelve_plain_refusals_still_read_refused_and_a_token_taken_in_each_round_verifies_whatever_else_came():
    assert identity.judge(finding(), [busy((401, 403, 401))]).reason == identity.REFUSED
    records = [{**r, "status": 503} if not r["matches_baseline"] else r for r in call().records]
    assert identity.judge(finding(), [identity.Fresh(records, DIGEST, ADDRESS)]).result == "reproduced"
    assert identity.BUSY_STATUSES == frozenset((408, 429, *range(500, 600)))


def test_the_busy_statuses_are_under_the_table_hash(monkeypatch):
    before = identity.table().sha256
    with monkeypatch.context() as patch:
        patch.setattr(identity, "BUSY_STATUSES", frozenset((429,)))
        identity.table.cache_clear()
        assert identity.table().sha256 != before
    identity.table.cache_clear()
    assert identity.table().sha256 == before


def test_no_input_gives_a_verdict_that_drops_a_finding():
    cases = [[call(rounds=r)] for r in ((0, 0, 0), (1, 0, 0), (1, 1, 1), (4, 4, 4), (0, 0, 4))]
    cases += [[call(rounds=(0, 0, 0), address=OTHER)], [None], [call(rounds=(0, 0, 0), digest="0" * 64)]]
    assert {identity.judge(finding(), c).result for c in cases} <= {"reproduced", "inconclusive"}


def test_three_rounds_taken_verify_at_any_address_and_none_taken_asks_the_address():
    # The judge counts first. Three rounds taken at a name's second address verify; only a
    # miss is held to the address of the finding's newest source (OTHER was its first, ADDRESS its last).
    assert identity.judge(finding(), [call(address=OTHER)]).result == "reproduced"
    v = identity.judge(finding(), [call(rounds=(0, 0, 0), address=OTHER)])
    assert (v.result, v.taken, v.reason) == ("inconclusive", 0, identity.ELSEWHERE)
    for bare in ({**finding(), "sources": [{"chain_seq": 7}]}, {**finding(), "sources": []}):
        assert identity.judge(bare, [call(rounds=(0, 0, 0))]).reason == identity.ELSEWHERE
        assert identity.judge(bare, [call()]).result == "reproduced"


@pytest.mark.parametrize("rounds", [(1, 0, 0), (1, 1, 0), (0, 0, 2)])
def test_one_or_two_rounds_of_three_is_inconclusive_never_dropped(rounds):
    v = identity.judge(finding(), [call(rounds=rounds)])
    assert (v.result, v.reason, v.taken) == ("inconclusive", identity.SOME, sum(1 for r in rounds if r))


def test_a_call_that_did_not_finish_is_inconclusive():
    # A failed call: a no_canary or open_page stop (nothing was sent), a network stop, a stopped run whose taken lines
    # run.jwt_stopped kept, or a refused output. None of these drops or proves anything, and its reason says to run again.
    v = identity.judge(finding(), [None])
    assert (v.result, v.taken, v.reason) == ("inconclusive", None, identity.FAILED) and "run again" in identity.FAILED


@pytest.mark.parametrize("calls", [[call()] * 2, [call()] * 3, [], "abc", {"records": []}])
def test_a_verdict_rests_on_exactly_one_call(calls):
    assert (identity.judge(finding(), calls).result, identity.judge(finding(), calls).reason) == ("inconclusive", identity.COUNT)


@pytest.mark.parametrize("bad", [[line()] * 4, [line()] * 8, [line()] * 13, [line("null_sig")] * 12, [{**line(), "matches_baseline": "yes"}] * 12,
                                 [line()] * 11 + ["x"], "x"])
def test_records_that_are_not_three_whole_rounds_of_the_attack_are_inconclusive(bad):
    # parse.jwt_check refuses a done call short of its lines; a record that reaches the judge so is no parser's, and a
    # refusal it cannot count is never read as an answer. One round alone (four lines) is no verdict either.
    v = identity.judge(finding(), [identity.Fresh(bad, DIGEST, ADDRESS)])
    assert (v.result, v.reason) == ("inconclusive", identity.SHAPE)


def test_a_check_whose_path_or_canary_changed_since_the_finding_is_inconclusive():
    # The finding holds the digest of the signed check it was made under; a fresh call under another entry of that id
    # tested another path or canary, so it says nothing of this finding, either way.
    moved = identity.check_sha256({**CHECK, "path": "/rest/user/other"})
    assert moved != DIGEST and identity.check_sha256({**CHECK, "canary": "other"}) != DIGEST
    for calls in ([call(digest=moved)], [call(rounds=(0, 0, 0), digest=moved)]):
        v = identity.judge(finding(), calls)
        assert (v.result, v.reason) == ("inconclusive", identity.MOVED), calls
    # The way out is said: a corrected check takes a new id, which makes a new finding.
    assert "takes a new id in the scope, which makes a new finding" in identity.MOVED


@pytest.mark.parametrize("f", [{}, {"standards": {}}, finding("key_confusion"), finding("other"), {**finding(), "standards": {"type": "x"}},
                               {"standards": {**finding()["standards"], "check": 3}}, {"standards": {**finding()["standards"], "check_sha256": "x"}}])
def test_a_finding_the_table_cannot_name_is_inconclusive(f):
    v = identity.judge(f, [call()])
    assert (v.result, v.reason) == ("inconclusive", identity.UNJUDGED)


def test_the_check_digest_covers_the_whole_signed_entry_and_no_order():
    assert identity.check_sha256(dict(reversed(list(CHECK.items())))) == DIGEST
    for key, other in (("id", "x"), ("target", "x.lab.test"), ("scheme", "https"), ("port", 3001)):
        assert identity.check_sha256({**CHECK, key: other}) != DIGEST
    assert len(DIGEST) == 64 and int(DIGEST, 16) >= 0


def test_the_attacks_are_the_live_profiles_and_each_is_one_the_parser_knows():
    prof = yaml.safe_load((ROOT / "profiles" / "identity" / "jwt_tool.live.yaml").read_text(encoding="utf-8"))
    assert [attack for attack in identity.ATTACKS if attack not in identity.RETIRED] == prof["inputs"]["attack"]["values"]
    assert set(identity.ATTACKS) <= set(parse.JWT_ATTACKS) and "key_confusion" not in identity.ATTACKS


def test_the_identity_part_holds_one_row_for_each_attack_and_its_hash_covers_every_number():
    rows = identity.table().rows
    assert list(rows) == list(identity.ATTACKS)
    assert all(row == identity.RULE for row in rows.values())
    assert (identity.RULE["calls"], identity.RULE["rounds"]) == (identity.CALLS, identity.ROUNDS) == (1, 3)
    assert identity.RULE["severity"] == {"scale": identity.SCALE, "rating": "critical"} and identity.RULE["cwe"] == "CWE-347"
    body = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))["verification"]
    sends = {"alg_none": 4, "null_sig": 1, "psychic_sig": 1, "jwks_inject": 1}
    assert identity.SENDS == sends == {a: parse.JWT_SENDS[a] for a in identity.ATTACKS}
    held = {"version": body["version"], "identity": body["identity"], "sends": sends, "busy": sorted(identity.BUSY_STATUSES),
            "reasons": list(identity.REASONS), "judge": identity.JUDGE}
    assert identity.table().sha256 == web.table_sha256({"verification": held})


def test_the_identity_part_moves_no_other_lanes_hash():
    doc = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    assert "identity" in doc["verification"] and web.table_problems(doc, web.table().kinds) == []
    # Each other lane's hash is of its own part and the version alone, so the identity part moves none of them.
    bare = copy.deepcopy(doc)
    del bare["verification"]["identity"]
    for part in ("ai", "mcp", "scout"):
        assert web.table_sha256({"verification": {"version": doc["verification"]["version"], part: doc["verification"][part]}}) == \
            web.table_sha256({"verification": {"version": bare["verification"]["version"], part: bare["verification"][part]}})


@pytest.mark.parametrize("edit", [lambda p: p.pop("alg_none"), lambda p: p.update({"key_confusion": dict(identity.RULE)}),
                                  lambda p: p["null_sig"].update({"rounds": 2}), lambda p: p["null_sig"]["severity"].update({"rating": "high"}),
                                  lambda p: p.update({"jwks_inject": p.pop("jwks_inject"), "alg_none": p.pop("alg_none")})])
def test_a_changed_identity_part_is_refused(edit, tmp_path):
    doc = yaml.safe_load((ROOT / web.TABLE_PATH).read_text(encoding="utf-8"))
    edit(doc["verification"]["identity"])
    (tmp_path / web.TABLE_PATH).parent.mkdir(parents=True)
    (tmp_path / web.TABLE_PATH).write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    with pytest.raises(VerifyError, match="verification.identity|identity\\."):
        identity.load(tmp_path)


def test_a_verdict_says_no_more_than_this_attack_at_this_check():
    # A miss may say "all N refused" of one attack at one check, never "safe", "clean" or "not vulnerable".
    for words in (identity.REFUSED, identity.REPRODUCED, identity.SOME, identity.FAILED, identity.MOVED, identity.SHAPE, identity.COUNT, identity.ELSEWHERE,
                  identity.BUSY):
        assert not any(w in words for w in ("safe", "clean", "not vulnerable", "checked")), words
    assert "after the operator's own token" in identity.REFUSED and "attack" in identity.REFUSED

def test_the_table_hash_covers_every_reason_the_judge_gives_and_its_own_number(monkeypatch):
    # Piece 4. Failed before: a word of a reason could change under an unmoved hash, and each older verdict read as forged.
    asked = [getattr(identity, name, None) for name in re.findall(r"\b[A-Z][A-Z0-9_]+\b", inspect.getsource(identity.judge)) if name != "RULE"]
    words = {text for held in asked for text in (held.values() if isinstance(held, dict) else [held]) if isinstance(text, str) and " " in text}
    assert words and words <= set(identity.REASONS)
    before = identity.table().sha256
    for name, value in (("REASONS", (*identity.REASONS[:-1], identity.REASONS[-1] + ".")), ("JUDGE", identity.JUDGE + 1)):
        with monkeypatch.context() as patch:
            patch.setattr(identity, name, value)
            identity.table.cache_clear()
            assert identity.table().sha256 != before, name
        identity.table.cache_clear()
    assert identity.table().sha256 == before


# Piece 4: the judge's answers over fixed cases, by its number. Whoever changes an answer adds a row under the next number
# and raises JUDGE; a row that stands is never edited, since verdicts under its hash are in chains already.
def judged_cases():
    busy = call(rounds=(0, 0, 0))._replace(records=[{**r, "status": 503} for r in call(rounds=(0, 0, 0)).records])
    return {"each round": (finding(), [call()]), "one round": (finding(), [call(rounds=(1, 0, 0))]), "refused": (finding(), [call(rounds=(0, 0, 0))]),
            "busy": (finding(), [busy]), "elsewhere": (finding(), [call(rounds=(0, 0, 0), address=OTHER)]), "a moved check": (finding(), [call(digest="0" * 64)]),
            "a failed call": (finding(), [None]), "no call": (finding(), []), "no records": (finding(), [identity.Fresh([], DIGEST, ADDRESS)]),
            "no attack": (finding("key_confusion"), [call()])}


ANSWERED = {1: {"each round": ("reproduced", 3, identity.REPRODUCED), "one round": ("inconclusive", 1, identity.SOME), "refused": ("inconclusive", 0, identity.REFUSED),
                "busy": ("inconclusive", 0, identity.BUSY), "elsewhere": ("inconclusive", 0, identity.ELSEWHERE), "a moved check": ("inconclusive", None, identity.MOVED),
                "a failed call": ("inconclusive", None, identity.FAILED), "no call": ("inconclusive", None, identity.COUNT), "no records": ("inconclusive", None, identity.SHAPE),
                "no attack": ("inconclusive", None, identity.UNJUDGED)}}


def test_the_judges_answers_are_the_ones_its_number_stands_for():
    got = {name: identity.judge(*case) for name, case in judged_cases().items()}
    assert {name: (v.result, v.taken, v.reason) for name, v in got.items()} == ANSWERED[identity.JUDGE]


# Every attack a version of the live profile ever sent (piece 3). A new one is added, and none is ever taken out: an older run
# record may name it, and a reader that does not know it stops the whole engagement. identity.RETIRED names one no longer sent.
SHIPPED = ("alg_none", "null_sig", "psychic_sig", "jwks_inject")


def test_every_attack_ever_shipped_is_still_known():
    assert identity.ATTACKS == SHIPPED and identity.RETIRED <= set(SHIPPED) and list(identity.table().rows) == list(SHIPPED)
