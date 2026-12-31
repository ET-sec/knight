import copy
import hashlib
import json
import re
import shutil
import types
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pairfix
import pytest
from opabin import needs_opa

from knight import approval, audit, binding, cli, passkey, profile, run, scope
from knight.gate import repo_root
from test_binding import inputs_for, read_from, runnable

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"
ROOT = repo_root()

CALL = {
    "engagement": "lab-001",
    "run_id": "r1",
    "lane": "infra",
    "tool": "metasploit",
    "profile": "check",
    "target": "juice-shop.lab.test",
    "args_sha256": "a" * 64,
    "exec_sha256": "e" * 64,
}


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


@pytest.fixture
def signed(keys):
    return approval.sign(dict(CALL), "operator-1", keys[0])



def test_an_over_deep_approval_file_is_an_approval_error(tmp_path):
    # On CPython 3.12 json.loads raises RecursionError on very deep nesting, which load_json let
    # escape; now the depth cap refuses it before the parser on every interpreter, as an ApprovalError.
    path = tmp_path / "approval.json"
    path.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    with pytest.raises(approval.ApprovalError, match=f"{path}"):
        approval.load_json(path, "approval")


def test_a_parser_that_recurses_too_deep_is_an_approval_error(tmp_path, monkeypatch):
    # The same refusal whichever interpreter runs the suite: a RecursionError from the parser is refused as unreadable,
    # in signer.loads' words.
    path = tmp_path / "approval.json"
    path.write_text("{}", encoding="utf-8")

    def recurse(text, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(approval.json, "loads", recurse)
    with pytest.raises(approval.ApprovalError, match=f"cannot read approval {path}: the text is not one JSON value"):
        approval.load_json(path, "approval")


def test_an_approval_that_holds_one_name_twice_is_an_approval_error(tmp_path):
    # Failing before the fix: load_json parsed with json.loads, which keeps the last of two values for one name,
    # so an approval holding "args_sha256" twice was read as the second; another reader may take the first. It is read
    # as signer.loads reads a signature, a name twice refused.
    path = tmp_path / "approval.json"
    path.write_text('{"args_sha256": "a", "args_sha256": "b"}', encoding="utf-8")
    with pytest.raises(approval.ApprovalError, match=f"cannot read approval {path}: a JSON object holds one name twice"):
        approval.load_json(path, "approval")


def test_an_over_deep_object_is_refused_at_the_cap_before_the_parser_reads_it(tmp_path, monkeypatch):
    # CPython 3.14's parser reads deep nesting without a RecursionError, and an object at
    # the top level then passed load_json whole. Failed before: with the parser reading it as 3.14 does, load_json
    # returned the object. The parser here is a stand in that returns an object, so the test means the same on every
    # interpreter: the cap refuses the file before the parser is reached.
    from knight import records

    path = tmp_path / "call.json"
    path.write_text('{"a": ' + "[" * (records.MAX_JSON_DEPTH + 1) + "]" * (records.MAX_JSON_DEPTH + 1) + "}", encoding="utf-8")
    monkeypatch.setattr(approval.json, "loads", lambda text, **kwargs: {"a": []})
    with pytest.raises(approval.ApprovalError, match=f"cannot read call {path}: JSON nests deeper than {records.MAX_JSON_DEPTH} levels"):
        approval.load_json(path, "call")
    # A file at the cap is read.
    path.write_text('{"a": ' + "[" * (records.MAX_JSON_DEPTH - 1) + "]" * (records.MAX_JSON_DEPTH - 1) + "}", encoding="utf-8")
    assert approval.load_json(path, "call") == {"a": []}


def test_sign_then_verify_sets_the_flag(signed, keys):
    verified = approval.verify(signed, CALL, "operator-1", keys[1])
    assert verified["signature_verified"] is True
    assert verified["nonce"] == signed["nonce"]


def test_every_approval_gets_its_own_nonce(keys):
    first = approval.sign(dict(CALL), "operator-1", keys[0])
    second = approval.sign(dict(CALL), "operator-1", keys[0])
    assert first["nonce"] != second["nonce"]


@pytest.mark.parametrize("field", ["engagement", "run_id", "lane", "tool", "profile", "target", "args_sha256", "exec_sha256"])
def test_approval_for_another_call_is_refused(signed, keys, field):
    other = dict(CALL, **{field: "other"})
    with pytest.raises(approval.ApprovalError, match=f"approval {field}"):
        approval.verify(signed, other, "operator-1", keys[1])


def test_the_refusal_names_neither_engagement(signed, keys):
    # The reason goes into this engagement's audit chain, which its client is handed and nobody can edit later.
    theirs = approval.sign(dict(CALL, engagement="other-client-007"), "operator-1", keys[0])
    for document, call in ((theirs, CALL), (signed, dict(CALL, engagement="other-client-007"))):
        with pytest.raises(approval.ApprovalError, match="approval engagement does not match the call's") as refused:
            approval.verify(document, call, "operator-1", keys[1])
        assert "other-client-007" not in str(refused.value) and CALL["engagement"] not in str(refused.value)


def test_a_profile_dropped_from_the_call_is_refused(signed, keys):
    call = {k: v for k, v in CALL.items() if k != "profile"}
    with pytest.raises(approval.ApprovalError, match="approval profile"):
        approval.verify(signed, call, "operator-1", keys[1])


@pytest.mark.parametrize("field", ["target", "expires", "nonce", "signed_by"])
def test_an_edited_field_breaks_the_signature(signed, keys, field):
    signed[field] = "changed"
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_an_added_field_breaks_the_signature(signed, keys):
    signed["standing"] = True
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_a_claimed_flag_is_discarded_before_checking(signed, keys):
    signed["signature_verified"] = False
    assert approval.verify(signed, CALL, "operator-1", keys[1])["signature_verified"] is True


def test_another_key_is_refused(signed, tmp_path):
    other_private, other_public = tmp_path / "x.key", tmp_path / "x.pub"
    scope.generate_key(other_private, other_public)
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", other_public)


def test_another_operator_is_refused(signed, keys):
    with pytest.raises(approval.ApprovalError, match="scope operator"):
        approval.verify(signed, CALL, "operator-2", keys[1])


@pytest.mark.parametrize("value", ["", "not base64!"])
def test_missing_or_garbled_signature_is_refused(signed, keys, value):
    signed["signature"] = value
    with pytest.raises(approval.ApprovalError):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_an_approval_holds_the_pairs_format_2_document(signed, keys):
    # Car W2: failing before, the approval held the Ed25519 half's signature in base64.
    from knight import signer

    assert isinstance(signed["signature"], dict) and signed["signature"]["format"] == 2
    signer.verify("approval", approval.canonical_bytes(signed), signed["signature"], scope.public_pair(keys[1]))
    # The same bytes signed as another kind do not pass for an approval.
    as_batch = signer.sign("batch", approval.canonical_bytes(signed), scope.private_pair(keys[0]))
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(dict(signed, signature=as_batch), CALL, "operator-1", keys[1])


def test_an_approval_signed_before_the_pair_is_refused(signed, keys):
    # What approval.sign stored before Knight signed with a pair: the Ed25519 half's signature in base64. It verifies for nothing now.
    import base64

    signed["signature"] = base64.b64encode(scope.private_pair(keys[0]).ed25519.sign(approval.canonical_bytes(signed))).decode("ascii")
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1])


@pytest.mark.parametrize("forge", ["the ML-DSA half stripped", "the ML-DSA half of another pair"])
def test_an_approval_signature_the_pair_did_not_make_whole_is_refused(signed, keys, forge):
    signed["signature"] = pairfix.FORGED[forge]("approval", approval.canonical_bytes(signed), keys[0])
    with pytest.raises(approval.ApprovalError, match="does not match its contents"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_expired_approval_is_refused(signed, keys, monkeypatch):
    later = approval._now() + timedelta(minutes=approval.TTL_DEFAULT_MINUTES + 1)
    monkeypatch.setattr(approval, "_now", lambda: later)
    with pytest.raises(approval.ApprovalError, match="expired"):
        approval.verify(signed, CALL, "operator-1", keys[1])


def test_unparseable_expiry_is_refused(keys):
    # Signed with a bad expiry so the signature itself is valid.
    bad = approval.sign(dict(CALL), "operator-1", keys[0])
    bad["expires"] = "tomorrow"
    bad.pop("signature")
    bad["signature"] = pairfix.pair_signed("approval", approval.canonical_bytes(bad), keys[0])
    with pytest.raises(approval.ApprovalError, match="not a UTC timestamp"):
        approval.verify(bad, CALL, "operator-1", keys[1])


def test_expiry_past_the_cap_is_refused_even_when_signed(keys):
    long = approval.sign(dict(CALL), "operator-1", keys[0])
    long["expires"] = (approval._now() + timedelta(hours=24)).strftime(approval.STAMP)
    long.pop("signature")
    long["signature"] = pairfix.pair_signed("approval", approval.canonical_bytes(long), keys[0])
    with pytest.raises(approval.ApprovalError, match="more than 30 minutes away"):
        approval.verify(long, CALL, "operator-1", keys[1])


def test_unsigned_nonce_missing_is_refused(keys):
    bad = approval.sign(dict(CALL), "operator-1", keys[0])
    bad.pop("nonce")
    bad.pop("signature")
    bad["signature"] = pairfix.pair_signed("approval", approval.canonical_bytes(bad), keys[0])
    with pytest.raises(approval.ApprovalError, match="no nonce"):
        approval.verify(bad, CALL, "operator-1", keys[1])


@pytest.mark.parametrize("ttl", [0, approval.TTL_MAX_MINUTES + 1])
def test_ttl_out_of_bounds_is_refused(keys, ttl):
    with pytest.raises(approval.ApprovalError, match="ttl"):
        approval.sign(dict(CALL), "operator-1", keys[0], ttl)


def test_call_without_an_argument_hash_cannot_be_approved(keys):
    with pytest.raises(approval.ApprovalError, match="args_sha256"):
        approval.sign({k: v for k, v in CALL.items() if k != "args_sha256"}, "operator-1", keys[0])


# Slice 3.4/3: a per-call approval binds exec_sha256, the hash of everything that decides what the call runs.


def test_call_without_an_exec_hash_cannot_be_approved(keys):
    with pytest.raises(approval.ApprovalError, match="call is missing exec_sha256"):
        approval.sign({k: v for k, v in CALL.items() if k != "exec_sha256"}, "operator-1", keys[0])


def test_the_summary_names_the_exec_hash(signed):
    assert signed["exec_sha256"] == "e" * 64
    assert f"exec {'e' * 12}," in approval.summary(signed)


# --- test accounts ----------------------------
# An approval binds the call's test account as it binds the target: one signed for account deploy, or for no account,
# never covers the same call naming another account, and the signer is shown the account it approves.


def test_an_approval_for_account_deploy_does_not_cover_the_same_call_as_admin(keys):
    signed = approval.sign(dict(CALL, account="deploy"), "operator-1", keys[0])
    with pytest.raises(approval.ApprovalError, match="approval account is not the one the call names"):
        approval.verify(signed, dict(CALL, account="admin"), "operator-1", keys[1])


def test_an_approval_with_no_account_does_not_cover_the_same_call_as_deploy(signed, keys):
    with pytest.raises(approval.ApprovalError, match="approval account is not the one the call names"):
        approval.verify(signed, dict(CALL, account="deploy"), "operator-1", keys[1])


def test_an_approval_for_account_deploy_covers_that_call_and_carries_the_account(keys):
    signed = approval.sign(dict(CALL, account="deploy"), "operator-1", keys[0])
    assert signed["account"] == "deploy"
    verified = approval.verify(signed, dict(CALL, account="deploy"), "operator-1", keys[1])
    assert verified["signature_verified"] is True
    # The verified approval is what the gate reads as input.approval, so the account reaches the gate with it.
    assert verified["account"] == "deploy"


def test_an_approval_for_account_deploy_does_not_cover_the_call_with_no_account(keys):
    signed = approval.sign(dict(CALL, account="deploy"), "operator-1", keys[0])
    with pytest.raises(approval.ApprovalError, match="approval account is not the one the call names"):
        approval.verify(signed, dict(CALL), "operator-1", keys[1])


def test_an_approval_with_no_account_keeps_the_shape_it_had_and_still_covers_a_call_with_none(signed, keys):
    # An approval signed before the account was bound holds no account key; absent binds as absent, so it still
    # verifies for a call that names none, and a call with no account signs the same document as before.
    assert "account" not in signed
    assert set(signed) == {*CALL, "signed_by", "expires", "nonce", "signature"}
    assert approval.verify(signed, dict(CALL), "operator-1", keys[1])["signature_verified"] is True


SUMMARY_FIELDS = dict(CALL, expires="2026-12-01T00:10:00Z")


def test_the_summary_with_no_account_is_what_it_was():
    assert approval.summary(dict(SUMMARY_FIELDS)) == (
        "approve infra/metasploit/check on juice-shop.lab.test for run r1 of lab-001, args aaaaaaaaaaaa, "
        "exec eeeeeeeeeeee, until 2026-12-01T00:10:00Z"
    )


def test_the_summary_names_the_account_it_approves():
    assert approval.summary(dict(SUMMARY_FIELDS, account="deploy")) == (
        "approve infra/metasploit/check on juice-shop.lab.test as account deploy for run r1 of lab-001, "
        "args aaaaaaaaaaaa, exec eeeeeeeeeeee, until 2026-12-01T00:10:00Z"
    )


# An approval signs only an account id of the scope's id pattern, the one the schema and the gate hold, so
# the summary the signer is shown can hold nothing else. A refused value is never quoted in the refusal.
BAD_ACCOUNTS = [5, None, ["deploy"], "", "Deploy", "deploy\n", "a" * 65]
GOOD_ACCOUNTS = ["deploy", "a_b-9", "a" * 64]
ACCOUNT_REFUSED = ("the call names an account that is not an account id of 1 to 64 characters from a-z, 0-9, _ and -, "
                   "so nothing is signed")


def test_the_account_id_pattern_is_the_schemas_and_the_gates():
    schema = json.loads((ROOT / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))
    assert schema["$defs"]["scope"]["properties"]["accounts"]["items"]["properties"]["id"]["pattern"] == approval.ACCOUNT_ID_PATTERN
    rego = (ROOT / "policy" / "gate.rego").read_text(encoding="utf-8")
    (held,) = re.findall(r"account_id if \{\s*is_string\(input\.account\)\s*regex\.match\(`([^`]*)`, input\.account\)", rego)
    assert held == approval.ACCOUNT_ID_PATTERN == "^[a-z0-9_-]{1,64}$"
    assert approval.ACCOUNT_ID.pattern == approval.ACCOUNT_ID_PATTERN


@pytest.mark.parametrize("value", BAD_ACCOUNTS, ids=repr)
def test_an_approval_is_never_signed_for_an_account_outside_the_id_pattern(keys, value):
    with pytest.raises(approval.ApprovalError) as refused:
        approval.sign(dict(CALL, account=value), "operator-1", keys[0])
    assert str(refused.value) == ACCOUNT_REFUSED


@pytest.mark.parametrize("value", GOOD_ACCOUNTS)
def test_an_approval_is_signed_for_an_account_of_the_id_pattern(keys, value):
    signed = approval.sign(dict(CALL, account=value), "operator-1", keys[0])
    assert approval.verify(signed, dict(CALL, account=value), "operator-1", keys[1])["account"] == value


def test_a_summary_of_a_signed_approval_never_holds_a_refused_account(keys):
    shown = {}
    for value in BAD_ACCOUNTS + GOOD_ACCOUNTS:
        try:
            signed = approval.sign(dict(CALL, account=value), "operator-1", keys[0])
        except approval.ApprovalError:
            continue
        shown[repr(value)] = approval.summary(signed)
    assert sorted(shown) == sorted(repr(v) for v in GOOD_ACCOUNTS)
    for value in GOOD_ACCOUNTS:
        assert f" as account {value} for run " in shown[repr(value)]


# Verify refuses a call whose account is outside the id pattern before it reads the approval, in one fixed
# sentence that quotes nothing of the value, however long it is or whatever it holds. A mismatch between two valid ids
# is still quoted (test_an_approval_for_account_deploy_does_not_cover_the_same_call_as_admin).
UNBOUNDED_ACCOUNTS = {"20000 characters": "a" * 20_000, "capital": "Deploy", "newline": "x\ndeploy"}
ACCOUNT_NOT_COVERED = ("the call names an account that is not an account id of 1 to 64 characters from a-z, 0-9, _ "
                       "and -, so no approval covers it")


@pytest.mark.parametrize("value", UNBOUNDED_ACCOUNTS.values(), ids=UNBOUNDED_ACCOUNTS.keys())
@pytest.mark.parametrize("bound", [None, "deploy"])
def test_verify_refuses_an_account_outside_the_id_pattern_and_quotes_none_of_it(keys, value, bound):
    signed = approval.sign(dict(CALL) if bound is None else dict(CALL, account=bound), "operator-1", keys[0])
    with pytest.raises(approval.ApprovalError) as refused:
        approval.verify(signed, dict(CALL, account=value), "operator-1", keys[1])
    assert str(refused.value) == ACCOUNT_NOT_COVERED
    assert value not in str(refused.value) and repr(value) not in str(refused.value)


def test_an_approval_signed_before_a_memory_edit_is_refused(tmp_path, keys, monkeypatch):
    # A memory edit leaves the command line, and so args_sha256, alone; the approval still refuses the call.
    root = tmp_path / "repo"
    for name in ("catalog", "profiles", "sandbox/guard", "sandbox/holder", "containers/nmap", "sandbox/wrapper", "containers/zap"):
        shutil.copytree(ROOT / name, root / name, ignore=shutil.ignore_patterns("__pycache__"))
    read_from(root, monkeypatch)
    lab_scope = scope.load(EXAMPLE)
    before = run.execute(dict(ZAP_CALL), lab_scope, keys[1], dry_run=True)
    signed = approval.sign(before.call, "operator-1", keys[0])
    assert approval.verify(signed, before.call, "operator-1", keys[1])["signature_verified"] is True
    path = root / "profiles" / "web" / "zap.baseline.yaml"
    text, n = re.subn(r"(?m)^memory: .*$", "memory: 2g", path.read_text(encoding="utf-8"))
    path.write_text(text if n else text + "memory: 2g\n", encoding="utf-8")
    after = run.execute(dict(ZAP_CALL), lab_scope, keys[1], dry_run=True)
    assert after.call["args_sha256"] == before.call["args_sha256"]
    assert after.call["exec_sha256"] != before.call["exec_sha256"]
    with pytest.raises(approval.ApprovalError, match="approval exec_sha256"):
        approval.verify(signed, after.call, "operator-1", keys[1])


def test_a_nonce_is_spent_once(signed, tmp_path):
    ledger = approval.Ledger(tmp_path / "state" / "approvals.db")
    assert not ledger.is_spent(signed["nonce"])
    ledger.spend(signed)
    assert ledger.is_spent(signed["nonce"])
    with pytest.raises(approval.ApprovalError, match="already used"):
        ledger.spend(signed)
    ledger.close()


def test_spent_nonces_survive_a_restart(signed, tmp_path):
    path = tmp_path / "approvals.db"
    first = approval.Ledger(path)
    first.spend(signed)
    first.close()
    second = approval.Ledger(path)
    assert second.is_spent(signed["nonce"])
    second.close()


# --- command line ------------------------------------------------------------


@pytest.fixture
def lab(tmp_path, keys):
    path = tmp_path / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    scope.sign(path, keys[0])
    return path


@pytest.fixture
def check_profile(monkeypatch):
    """A profile file for metasploit's check profile, which the repository does not ship: nmap's, so this exploit class
    call dry-runs and hashes the way knight approve --call and knight gate check need. knight run refuses a tool on the
    catalog's grandfather list, metasploit among them, so the list is emptied too. It takes the exploit class the
    catalog gives the check profile, since binding.members refuses a profile whose class is not the catalog's."""
    nmap = ROOT / "profiles" / "scout" / "nmap.yaml"
    data = dict(profile.load("scout", "nmap").data, **{"class": "exploit"})
    real = profile.read

    def read(lane, tool, root=None, catalog_profile=None):
        if (lane, tool, catalog_profile) == ("infra", "metasploit", "check"):
            return profile.Profile(dict(data)), "profiles/infra/metasploit.check.yaml", nmap.read_bytes()
        return real(lane, tool, root, catalog_profile)

    monkeypatch.setattr(profile, "read", read)
    monkeypatch.setattr(run.tools, "grandfathered", frozenset)


def file_call(lab, keys, call):
    """`call` as a call file holds it: the argument hash the harness takes, and no exec_sha256, which knight approve --call fills."""
    body = {k: v for k, v in call.items() if k not in ("args_sha256", "exec_sha256")}
    return body | {"args_sha256": run.execute(dict(body), scope.load(lab), keys[1], dry_run=True).call["args_sha256"]}


@pytest.fixture
def files(tmp_path, lab, keys, check_profile):
    call = tmp_path / "call.json"
    call.write_text(json.dumps(file_call(lab, keys, CALL)))
    signed = tmp_path / "approval.json"
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(signed)]) == 0
    return call, signed


def check(lab, keys, call, *extra):
    return cli.main(["gate", "check", "--scope", str(lab), "--pub", str(keys[1]), "--call", str(call), *extra])


ZAP_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test",
            "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
FORGED = {"exec_sha256": "f" * 64, "isolation": "none", "network_mode": "host", "effective_class": "free", "artifact_proofs": [{"sha256": "0" * 64}]}


def test_check_strips_and_sets_exec_sha256(lab, keys, tmp_path, monkeypatch, capsys):
    # Slice 3.4/2: knight gate check hands the gate the harness's exec_sha256, as knight run does, and drops a call
    # file's value for every field only the harness may set.
    asked = []
    monkeypatch.setattr(cli.gate, "ask", lambda call, s: asked.append(dict(call)) or cli.gate.Decision(True, []))
    call = tmp_path / "zap.json"
    call.write_text(json.dumps(dict(ZAP_CALL, subject_kind="host", **FORGED)))
    assert check(lab, keys, call) == 0
    (seen,) = asked
    assert seen["exec_sha256"] == binding.exec_sha256("web", "zap", "baseline", ZAP_CALL["inputs"])
    assert not {"isolation", "network_mode", "effective_class", "artifact_proofs"} & seen.keys()
    assert "subject_kind" not in seen and seen["egress_port"] == 3000
    # A call the hash cannot read (no profile file for it) loses the file's value and gets none, so the gate judges it without one.
    call.write_text(json.dumps(dict(CALL, **FORGED)))
    assert check(lab, keys, call) == 0
    assert not {"exec_sha256", "isolation", "network_mode", "effective_class", "artifact_proofs"} & asked[1].keys()


def test_approve_call_fills_exec_sha256_from_a_dry_run(lab, keys, tmp_path, capsys):
    want = binding.exec_sha256("web", "zap", "baseline", ZAP_CALL["inputs"])
    call, out = tmp_path / "zap.json", tmp_path / "approval.json"
    body = file_call(lab, keys, ZAP_CALL)
    call.write_text(json.dumps(body))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    signed = json.loads(out.read_text())
    assert signed["exec_sha256"] == want
    assert approval.verify(signed, body | {"exec_sha256": want}, "operator-1", keys[1])["signature_verified"] is True
    # A value in the file is kept only when it is the harness's.
    call.write_text(json.dumps(body | {"exec_sha256": want}))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    capsys.readouterr()
    call.write_text(json.dumps(body | {"exec_sha256": "f" * 64}))
    out.unlink()
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
    assert f"call exec_sha256 {'f' * 64!r} does not match the harness's {want!r}" in capsys.readouterr().err
    assert not out.exists()


def test_approve_call_signs_no_ipv6_call_to_a_profile_that_serves_ipv4_alone(lab, keys, tmp_path, capsys):
    # README says knight approve --call refuses any call the harness cannot run. It signed this one, and
    # knight run then refused it. Its argument hash carries the family, so only the profile's families stop it.
    call, out = tmp_path / "zap6.json", tmp_path / "approval.json"
    body = file_call(lab, keys, dict(ZAP_CALL, address_family=6))
    assert body["args_sha256"] != file_call(lab, keys, ZAP_CALL)["args_sha256"]
    call.write_text(json.dumps(body))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
    said = capsys.readouterr()
    assert "the call does not run: the web/zap/baseline profile names no family 6 arguments (family_args), so knight run never makes a family 6 call to it" in said.err
    assert said.out == "" and not out.exists()


# A step list is shown whole, in the ASCII word its argv passes, before
# a person signs it. Failed before the steps input existed: the browse profile refused the call's steps input, so the
# dry run raised and approve --call wrote nothing.
BROWSE_STEPS = [{"type": "open", "path": "/login"}, {"type": "click", "role": "button", "name": "Log in"}, {"type": "capture"}]
BROWSE_WORD = '[{"path":"/login","type":"open"},{"name":"Log in","role":"button","type":"click"},{"type":"capture"}]'
BROWSE_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "playwright", "profile": "browse", "target": "juice-shop.lab.test",
               "inputs": {"scheme": "http", "port": 3000, "steps": BROWSE_STEPS}}


def test_approve_call_shows_the_step_list_as_its_word_before_signing(lab, keys, tmp_path, capsys, monkeypatch):
    call, out = tmp_path / "browse.json", tmp_path / "approval.json"
    call.write_text(json.dumps(file_call(lab, keys, BROWSE_CALL)))
    capsys.readouterr()
    seen = []
    real = approval.sign
    monkeypatch.setattr(approval, "sign", lambda *a, **k: seen.append(capsys.readouterr().out) or real(*a, **k))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    assert len(seen) == 1 and seen[0].startswith(f"playwright on juice-shop.lab.test:  steps {BROWSE_WORD}\n")
    assert json.loads(out.read_text())["exec_sha256"] == binding.exec_sha256("web", "playwright", "browse", BROWSE_CALL["inputs"])


# Failed before: a person signed twelve characters of a hash, and the seeds were shown
# once the signature was made.
def quoted(lines):
    """The arguments a printed command line holds, read back from their quotes, one from each line."""
    lines = [line.strip() for line in lines]
    at = next(n for n, line in enumerate(lines) if line.startswith("it runs this command line over IPv"))
    out = []
    for line in lines[at + 1:]:
        if not line.startswith('"'):
            break
        out.append(json.loads(line))
    return out


def test_approve_call_shows_the_whole_command_line_it_binds_before_signing(lab, keys, tmp_path, capsys, monkeypatch):
    call, out = tmp_path / "zap.json", tmp_path / "approval.json"
    body = file_call(lab, keys, ZAP_CALL)
    call.write_text(json.dumps(body))
    capsys.readouterr()
    seen = []
    real = approval.sign
    monkeypatch.setattr(approval, "sign", lambda *a, **k: seen.append(capsys.readouterr().out) or real(*a, **k))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    [before] = seen
    assert before.splitlines()[:2] == ["zap on juice-shop.lab.test:", "  it runs this command line over IPv4, one argument on each line:"]
    # What was shown is what was signed: the arguments read back from the screen hash to the approval's own hash.
    assert profile.args_sha256(quoted(before.splitlines())) == json.loads(out.read_text())["args_sha256"]


def test_nothing_is_signed_when_the_command_line_shown_is_not_the_one_the_hash_binds(keys):
    argv = ["nmap", "-p", "80", "juice-shop.lab.test"]
    asked = []
    for family in profile.FAMILIES:
        call = dict(CALL, args_sha256=profile.args_sha256(argv, family=family))
        assert approval.sign(call, "operator-1", keys[0], argv=argv, family=family)["args_sha256"] == call["args_sha256"]
        # The other family's hash is another one, so a call shown as IPv4 is never signed for IPv6.
        with pytest.raises(approval.ApprovalError, match="so nothing is signed"):
            approval.sign(call, "operator-1", keys[0], argv=argv, family=10 - family)
        with pytest.raises(approval.ApprovalError, match="is not the one the call's args_sha256 binds, so nothing is signed"):
            approval.sign(call, "operator-1", keys[0], 10, [{"name": "a"}], lambda *a: asked.append(a), argv=["nmap", "-p", "1-65535", "juice-shop.lab.test"], family=family)
    assert asked == []


def test_the_passkey_page_names_every_argument_and_hides_no_character(keys):
    # A space inside an argument, a quote, a letter that looks like another, and a mark that turns the line round.
    argv = ["tool", "a b", 'say "x"', "\u0441url", "\u202egnp.exe", "", "line\nrank 2", "{resolved_ip}"]
    call, pages = dict(CALL, args_sha256=profile.args_sha256(argv)), []
    approval.sign(call, "operator-1", keys[0], 10, [{"name": "a"}], lambda document, approvers, page: pages.append(page) or {}, argv=argv)
    [page] = pages
    assert page[0] == approval.summary(approval.unverified({**call, "expires": page[0].rsplit("until ", 1)[1]}))
    assert quoted(page) == argv and all(line.isascii() and "\n" not in line for line in page)
    assert page[-1] == "a word in braces is filled in as the call starts, such as the address Knight looks up"


def test_the_passkey_page_says_what_a_seeded_read_writes_above_its_command_line(keys):
    # Two rules joined: with either alone the page held the one and not the other.
    argv, pages = ["signin", "--seed"], []
    call = dict(CALL, tool="signin", profile="seed", args_sha256=profile.args_sha256(argv), inputs={"object": "/api/notes/1", "seed_field": "title"})
    approval.sign(call, "operator-1", keys[0], 10, [{"name": "a"}], lambda document, approvers, page: pages.append(page) or {}, argv=argv)
    [page] = pages
    assert "THIS CALL WRITES a random canary into member title of /api/notes/1 with one PATCH" in page[0]
    assert quoted(page) == argv and sum("WRITES" in line for line in page) == 1


def test_a_request_body_is_shown_as_text_and_a_larger_member_by_its_size(home_inputs, monkeypatch):
    # Failed before: a body that changes data at the client's stood on the page as its hash.
    def lines_of(data, cap=8192):
        pin = hashlib.sha256(data).hexdigest()
        (home_inputs / pin).write_bytes(data)
        monkeypatch.setattr(profile, "load", lambda *a, **k: SimpleNamespace(data={"inputs": {"body": {"type": "sha256", "max_bytes": cap}}}, values=lambda given: given))
        return approval.member_lines({"lane": "web", "tool": "replay", "inputs": {"body": pin}})

    assert lines_of(b'{"amount": 10000,\n "to": "\xd1\x81ash"}') == ["input body holds 33 bytes:", r'''  "{\"amount\": 10000,\n"''', r'''  " \"to\": \"\u0441ash\"}"''']
    assert lines_of(b"") == ["input body holds 0 bytes"]
    assert lines_of(b"\xff") == ["input body holds 1 byte, which are not UTF-8 text, so each byte stands for itself:", r'''  "\u00ff"''']
    large = b"a" * 8193
    assert lines_of(large, 4194304) == [f"input body is a file of 8193 bytes, SHA-256 {hashlib.sha256(large).hexdigest()}: not shown here, so read it before you sign: it is inputs/{hashlib.sha256(large).hexdigest()} under the Knight home"]
    # The file is held to its hash as the run holds it, and one that is gone or another is signed for by nobody.
    (home_inputs / hashlib.sha256(b"gone").hexdigest()).write_bytes(b"other")
    for pin, why in ((hashlib.sha256(b"gone").hexdigest(), "does not hash to its pinned value"), ("0" * 64, "no member file")):
        with pytest.raises(approval.ApprovalError, match=f"{why}.*the call would not run, so nothing is signed"):
            approval.member_lines({"lane": "web", "tool": "replay", "inputs": {"body": pin}})


@pytest.fixture
def home_inputs(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    (tmp_path / "home" / "inputs").mkdir(parents=True)
    return tmp_path / "home" / "inputs"


def test_a_plan_candidate_or_call_shows_its_steps_in_the_word_form_and_nothing_for_no_steps():
    assert cli._steps_shown(BROWSE_CALL) == f"  steps {BROWSE_WORD}" and BROWSE_WORD == profile.steps_word(BROWSE_STEPS)
    assert BROWSE_WORD.isascii() and cli._steps_shown({**BROWSE_CALL, "inputs": {**BROWSE_CALL["inputs"], "steps": [{"type": "open", "path": "/\u00e9"}]}}) == ""
    assert cli._steps_shown(ZAP_CALL) == "" and cli._steps_shown(None) == "" and cli._steps_shown({"inputs": []}) == ""


# A disguised crawl's typed pages are shown, in the one word its argv
# passes and its hashes bind (profile.paths_word), before a person signs, on the call's road and the plan's, as a step
# list is. Failed before its change: only a steps input was shown, so the pages a crawl opens were never seen.
CRAWL_PAGES = ["/", "/login?next=/basket"]
CRAWL_CALL = {"engagement": "lab-001", "run_id": "s1", "lane": "web", "tool": "stealth", "profile": "crawl", "target": "juice-shop.lab.test",
              "inputs": {"scheme": "http", "port": 3000, "pages": CRAWL_PAGES}}


def test_a_crawls_typed_pages_are_shown_in_their_word_before_signing():
    word = profile.paths_word(CRAWL_PAGES, "pages")
    assert cli._steps_shown(CRAWL_CALL) == f"  pages {word}" and word.isascii() and "/login?next=/basket" in word
    # A page list its profile refuses is never shown, since such a call never runs, as a step list is not.
    assert cli._steps_shown({**CRAWL_CALL, "inputs": {**CRAWL_CALL["inputs"], "pages": ["/a/../b"]}}) == ""


# three kinds of typed list reach a person who signs, a browse job's steps, a signed-in workflow's
# steps and a disguised crawl's pages, and each approval binds its list by hash alone. Each is printed whole, in the word its argv
# passes, before the signature is made. Failed with either side of the join alone: the other side's kind was not printed.
WORKFLOW_STEPS = [{"type": "sign_in"}, {"type": "open", "path": "/shop/weak/cart"},
                  {"type": "fill", "role": "textbox", "name": "Note", "value": "leave at the door"}, {"type": "click", "role": "button", "name": "Pay"}]
WORKFLOW_CALL = {"engagement": "lab-001", "run_id": "w1", "lane": "web", "tool": "playwright", "profile": "workflow", "target": "juice-shop.lab.test",
                 "account": "customer", "inputs": {"scheme": "http", "port": 3000, "steps": WORKFLOW_STEPS, "marker": "knight-lab-order-confirmed"}}
UNPACED = "this call is not held to any request rate: up to 512 requests in one browser run, as fast as the browser asks"


def test_approve_says_of_each_browser_job_before_the_signature_that_it_keeps_no_rate(lab, keys, tmp_path, capsys, monkeypatch):
    # Failed before: the person who signs one call saw its steps and its command line, and nothing of its speed.
    call, out = tmp_path / "call.json", tmp_path / "approval.json"
    call.write_text(json.dumps(file_call(lab, keys, BROWSE_CALL)))
    capsys.readouterr()
    seen, real = [], approval.sign
    monkeypatch.setattr(approval, "sign", lambda *a, **k: seen.append(capsys.readouterr().out) or real(*a, **k))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    assert len(seen) == 1 and f"playwright/browse on juice-shop.lab.test: {UNPACED}\n" in seen[0]
    # The four, by the scope's own table, and no other job; a value that is no call says nothing.
    for job in scope.BROWSER_UNPACED:
        tool, prof = job.split(".")
        # The variant's call is two browser runs, so it says so: 1,024 requests and not 512.
        twice = ", and it is two such runs" if job == "playwright.variant" else ""
        assert "this call " + scope.unpaced_words({"lane": "web", "tool": tool, "profile": prof}) == UNPACED + twice, job
    for other in (ZAP_CALL, {**BROWSE_CALL, "profile": "none"}, {**BROWSE_CALL, "lane": "ai"}, {"lane": "web", "tool": "stealth", "profile": "crawl"}, None, "x"):
        assert scope.unpaced_words(other) == "", other


def test_the_passkeys_own_text_says_which_calls_keep_no_rate():
    # Failed before: the terminal said it, and the text the person touches the passkey for did not.
    from knight import batch

    held = {"engagement": "lab-001", "run_id": "r1", "target": "juice-shop.lab.test", "args_sha256": "a" * 64, "exec_sha256": "b" * 64, "expires": "later"}
    said = {name: approval.summary({**held, "lane": "web", "tool": tool, "profile": prof}, None)
            for name, tool, prof in (("map", "api-map", "browser"), ("browse", "playwright", "browse"), ("variant", "playwright", "variant"),
                                     ("static", "api-map", "static"))}
    words = UNPACED.replace("this call", "THIS CALL")
    assert words + ", for run" in said["map"] and words in said["browse"] and f"{words}, and it is two such runs" in said["variant"]
    assert "THIS CALL" not in said["static"]
    items = [{**held, "rank": n, "lane": "web", "tool": tool, "profile": prof} for n, (tool, prof) in enumerate((("api-map", "static"), ("api-map", "browser")), 1)]
    page = batch.summary({"items": items, "plan_sha256": "c" * 64, "plan_entry": 1, "run_id": "r1", "engagement": "lab-001", "expires": "later"})
    assert page.count(words) == 1 and page.index(words) > page.index("rank 2 ")


def test_approve_plan_says_which_of_its_calls_keep_no_rate(lab, keys, tmp_path, capsys, monkeypatch):
    doc = {"candidates": [dict(BROWSE_CALL, rank=1), dict(ZAP_CALL, rank=2), dict(BROWSE_CALL, rank=3)]}
    seen = []

    def sign(*args, before_signing, **kwargs):
        before_signing([1, 2])
        seen.append(capsys.readouterr().out)
        return {"items": [], "plan_sha256": "a" * 64, "plan_entry": 1, "expires": "later"}

    monkeypatch.setattr(cli, "_read_plan", lambda path: doc)
    monkeypatch.setattr(cli.batch, "sign", sign)
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", "p.json", "--run-id", "r1",
                     "--out", str(tmp_path / "batch.json")]) == 0
    # A rank that is not signed for is not shown.
    assert [line for line in seen[0].splitlines() if UNPACED in line] == [f"  rank 1: {UNPACED}"]


KINDS = {"steps": (BROWSE_CALL, f"steps {BROWSE_WORD}"),
         "paths": (CRAWL_CALL, 'pages ["/","/login?next=/basket"]'),
         "workflow_steps": (WORKFLOW_CALL, 'steps [{"type":"sign_in"},{"path":"/shop/weak/cart","type":"open"},'
                                           '{"name":"Note","role":"textbox","type":"fill","value":"leave at the door"},'
                                           '{"name":"Pay","role":"button","type":"click"}]')}


@pytest.mark.parametrize("kind", sorted(KINDS))
def test_the_signer_sees_each_kind_of_typed_list_before_signing(lab, keys, tmp_path, capsys, monkeypatch, kind):
    body, shown = KINDS[kind]
    prof = profile.load(body["lane"], body["tool"], catalog_profile=body["profile"])
    assert kind in {spec["type"] for spec in prof.data["inputs"].values()}
    call = tmp_path / "call.json"
    call.write_text(json.dumps(body))
    # What the dry run needs of this machine, a relay's image and an account, is other tests': here it says yes.
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: types.SimpleNamespace(status="dry_run", reasons=[], argv=["a", "command"], call={**c, "exec_sha256": "0" * 64}))
    seen = []

    def stop(*args, **kwargs):
        seen.append(capsys.readouterr().out)
        raise approval.ApprovalError("stopped by the test before the signature")

    monkeypatch.setattr(approval, "sign", stop)
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(tmp_path / "approval.json")]) == 2
    assert [text.splitlines()[0] for text in seen] == [f"{body['tool']} on juice-shop.lab.test:  {shown}"]
    # So is the marker a signed-in flow's last page is read for. Failed before: it came after the signature.
    assert seen[0].splitlines().count("  marker knight-lab-order-confirmed") == (kind == "workflow_steps")


def test_every_kind_of_typed_list_a_runnable_profile_takes_is_one_of_those():
    takes = {spec["type"] for lane, tool, name in runnable() for spec in (profile.load(lane, tool, catalog_profile=name).data.get("inputs") or {}).values()}
    assert takes & {*profile.STEPS_TYPES, "paths"} == set(KINDS) == {*profile.STEPS_TYPES, "paths"}


def test_approve_call_refuses_a_call_that_does_not_run(lab, keys, tmp_path, capsys):
    # knight run refuses metasploit, a tool on the catalog's grandfather list, so there is no call to bind.
    call, out = tmp_path / "call.json", tmp_path / "approval.json"
    call.write_text(json.dumps({k: v for k, v in CALL.items() if k != "exec_sha256"}))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
    assert "the call does not run: 'metasploit' is on the catalog's grandfather list" in capsys.readouterr().err
    assert not out.exists()


def test_approve_call_refuses_a_profile_with_no_file(lab, keys, tmp_path, capsys, monkeypatch):
    # ZAP's active profile is exploit class in the catalog. Its file is read here from a folder that holds none, as
    # before that file was written, so the dry run has nothing to hash.
    real = profile.read
    monkeypatch.setattr(profile, "read", lambda lane, tool, root=None, catalog_profile=None: real(lane, tool, tmp_path if catalog_profile == "active" else root, catalog_profile))
    active = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop.lab.test"}
    call, out = tmp_path / "call.json", tmp_path / "approval.json"
    call.write_text(json.dumps(active))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
    err = capsys.readouterr().err
    assert "the call does not run" in err and "no usable profile for web/zap/active" in err, err
    assert not out.exists()


@needs_opa
def test_cli_exploit_call_needs_the_approval(lab, keys, files, tmp_path, capsys):
    call, signed = files
    ledger = str(tmp_path / "approvals.db")
    assert check(lab, keys, call) == 2
    assert "needs a signed approval" in capsys.readouterr().out
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", ledger) == 0
    assert capsys.readouterr().out.strip() == "allow"


@needs_opa
def test_cli_discards_an_approval_smuggled_in_the_call(lab, keys, files, tmp_path, capsys):
    call, signed = files
    smuggled = dict(CALL, approval=dict(json.loads(signed.read_text()), signature_verified=True))
    call.write_text(json.dumps(smuggled))
    assert check(lab, keys, call) == 2
    assert "needs a signed approval" in capsys.readouterr().out


def test_cli_refuses_a_tampered_approval(lab, keys, files, tmp_path, capsys):
    call, signed = files
    doc = json.loads(signed.read_text())
    doc["target"] = "example.com"
    signed.write_text(json.dumps(doc))
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert "does not match its contents" in capsys.readouterr().err


def test_cli_refuses_a_spent_approval(lab, keys, files, tmp_path, capsys):
    call, signed = files
    path = tmp_path / "a.db"
    ledger = approval.Ledger(path)
    ledger.spend(json.loads(signed.read_text()))
    ledger.close()
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(path)) == 2
    assert "already used" in capsys.readouterr().err


def test_cli_default_ledger_lives_under_knight_home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    assert approval.default_ledger() == tmp_path / "home" / "approvals.db"


# Each test below failed before its fix.


def test_cli_gate_check_refuses_an_approval_the_chain_records_as_spent(lab, keys, files, tmp_path, capsys):
    call, signed = files
    nonce = json.loads(signed.read_text())["nonce"]
    audit.append("lab-001", "call_started", {"run_id": "r1"})
    spent = audit.append("lab-001", "approval_spent", {"nonce": nonce, "run_id": "r1"})
    # The ledger is new and empty: only the chain names the nonce.
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert f"approval nonce {nonce} was already used: spent at audit chain entry {spent['seq']}" in capsys.readouterr().err


def test_an_approval_signed_again_over_the_same_body_is_spent_by_its_nonce(lab, keys, files, tmp_path, capsys):
    # A signature document's hash is never a replay key. The module lattice
    # digital signature algorithm (ML-DSA) half signs at random, so the pair signs one approval's body as two documents
    # with two digests. The spend is keyed on the nonce the signed body holds, so spending one spends the other, in the
    # chain and in the ledger. Failing before W3 only on the record's word: the key file was recorded as ed25519.
    call, path = files
    first = json.loads(path.read_text())
    second = {**first, "signature": pairfix.pair_signed("approval", approval.canonical_bytes(first), keys[0])}
    assert first["signature"]["ed25519"] == second["signature"]["ed25519"]
    assert first["signature"]["mldsa65"] != second["signature"]["mldsa65"]
    verified = scope.verify(lab, keys[1])
    signers = [passkey.check_document(doc, approval.canonical_bytes(doc), verified) for doc in (first, second)]
    assert [s["kind"] for s in signers] == ["pair", "pair"] and signers[0]["signature_sha256"] != signers[1]["signature_sha256"]
    audit.append("lab-001", "call_started", {"run_id": "r1"})
    spent = audit.append("lab-001", "approval_spent", {"nonce": first["nonce"], "run_id": "r1", "signer": signers[0]})
    path.write_text(json.dumps(second))
    assert check(lab, keys, call, "--approval", str(path), "--ledger", str(tmp_path / "a.db")) == 2
    assert f"approval nonce {first['nonce']} was already used: spent at audit chain entry {spent['seq']}" in capsys.readouterr().err
    ledger = approval.Ledger(tmp_path / "b.db")
    ledger.spend(first)
    with pytest.raises(approval.ApprovalError, match="already used"):
        ledger.spend(second)
    ledger.close()


def test_cli_gate_check_refuses_a_chain_it_cannot_decode_with_a_reason(lab, keys, files, tmp_path, capsys):
    # Failed before its fix: a chain file holding a byte that is not UTF-8 raised
    # UnicodeDecodeError as a traceback. The scope check reads the chain first, for the passkey policy record, so that
    # is where a real file of such bytes is refused, with the reason, before the nonce lookup is reached.
    call, signed = files
    audit.append("lab-001", "call_started", {"run_id": "r1"})
    path = audit.chain_path("lab-001")
    path.write_bytes(path.read_bytes()[:-2] + b"\xff}\n")
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert "the audit chain does not verify: it holds bytes that are not UTF-8 text" in capsys.readouterr().err


def test_cli_gate_check_refuses_an_approval_that_names_no_engagement(lab, keys, files, tmp_path, monkeypatch, capsys):
    # A verified approval without an engagement raised KeyError as a traceback.
    call, signed = files
    monkeypatch.setattr(cli.approval, "verify", lambda *a, **k: {"signature_verified": True})
    assert check(lab, keys, call, "--approval", str(signed), "--ledger", str(tmp_path / "a.db")) == 2
    assert "names no engagement" in capsys.readouterr().err


def test_spent_at_names_the_entry_that_spent_the_nonce():
    entries = [
        {"seq": 0, "kind": "call_started", "data": {"nonce": "n1"}},
        {"seq": 1, "kind": "approval_spent", "data": {"nonce": "n2"}},
        {"seq": 2, "kind": "approval_spent", "data": {"nonce": "n1"}},
    ]
    assert approval.spent_at(entries, "n1") == 2
    assert approval.spent_at(entries, "n2") == 1
    assert approval.spent_at(entries, "n3") is None
    assert approval.spent_at([], "n1") is None


def test_a_nonce_spent_inside_a_start_is_spent():
    # Failed before the fix: spent_at read approval_spent entries only, so a nonce the commit spent inside its call
    # start read as unspent and the approval could run again.
    entries = [
        {"seq": 0, "kind": "call_started", "data": {"run_id": "r1", "spend": {"nonce": "n1", "batch": None, "signer": None}}},
        {"seq": 1, "kind": "approval_spent", "data": {"nonce": "n2"}},
        {"seq": 2, "kind": "call_started", "data": {"run_id": "r1", "spend": {"nonce": "n3", "batch": "b1", "signer": None}}},
        # Only the spend object spends: not a top-level nonce, a spend that is not an object, or another kind.
        {"seq": 3, "kind": "call_started", "data": {"spend": "n4"}},
        {"seq": 4, "kind": "call", "data": {"spend": {"nonce": "n5"}}},
        {"seq": 5, "kind": "call_started", "data": "n6"},
    ]
    assert [approval.spent_at(entries, n) for n in ("n1", "n2", "n3", "n4", "n5", "n6")] == [0, 1, 2, None, None, None]


def test_cli_approve_needs_an_operator(tmp_path, keys, capsys):
    bare = tmp_path / "bare.yaml"
    bare.write_text("scope:\n  engagement: lab-001\n")
    call = tmp_path / "call.json"
    call.write_text(json.dumps(CALL))
    out = tmp_path / "a.json"
    assert cli.main(["approve", "--scope", str(bare), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
    assert "names no operator" in capsys.readouterr().err


def test_cli_unreadable_call_is_refused(lab, keys, tmp_path, capsys):
    call = tmp_path / "call.json"
    call.write_text("[1, 2]")
    assert check(lab, keys, call) == 2
    assert "not a JSON object" in capsys.readouterr().err


# knight approve --call printed the tool, target and run of an active call, and not the seeds the signature
# covers, so an operator signed seeds unseen. It now names each one, as the call holds them, after what it signed. The
# signed document is unchanged. Failed before the print.
ACTIVE_CALL = dict(ZAP_CALL, profile="active", inputs={"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3,
                                                        "scan_minutes": 2, "policy": "lab-1",
                                                        "seeds": ["/rest/products/search?q=apple", "/b?x=1"]})


def test_approve_call_names_the_seeds_it_signs(lab, keys, tmp_path, capsys):
    call, out = tmp_path / "active.json", tmp_path / "approval.json"
    body = file_call(lab, keys, ACTIVE_CALL)
    call.write_text(json.dumps(body))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    # Before the signature, right behind the command line that binds them.
    lines = capsys.readouterr().out.splitlines()
    assert lines[-3:-1] == ["  seed /b?x=1", "  seed /rest/products/search?q=apple"]
    assert lines[-1].startswith("approved zap on juice-shop.lab.test for run r1 until ")
    signed = json.loads(out.read_text())
    assert signed["args_sha256"] == body["args_sha256"]
    # A call that names no seed prints none.
    call.write_text(json.dumps(file_call(lab, keys, dict(ACTIVE_CALL, inputs={k: v for k, v in ACTIVE_CALL["inputs"].items() if k != "seeds"}))))
    out.unlink()
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[-1].startswith("approved zap on ") and not [line for line in lines if line.startswith("  seed ")]


# A call names an account only on the sign-in profile: any other profile's call
# that names one is refused before the gate, its dry run included, so these two tests file a sign-in call under a
# signed scope that lists the account with its sign-in step, at gray_box, since the gate refuses a black_box scope that
# lists test accounts. The step writes scheme http, as the call does: a step that names none signs in over https,
# and the run loop refuses a call whose scheme is not the step's, its dry run too. Failed before:
# the step named no scheme, so the dry run refused the http call and gave no argument hash.
ACCOUNT_SIGNIN = {"kind": "json", "path": "/rest/user/login", "username_field": "email", "password_field": "password",
                  "session": {"kind": "bearer", "name": "authentication.token"}, "check_path": "/rest/user/whoami", "port": 3000,
                  "scheme": "http"}
SIGNIN_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "signin", "profile": "account",
               "target": "juice-shop.lab.test", "inputs": {"scheme": "http", "port": 3000}}


@pytest.fixture
def account_lab(tmp_path, keys):
    """The example lab scope listing the test account deploy, with its sign-in step, signed with the test's key."""
    import yaml

    path = tmp_path / "accounts.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["knowledge"] = {"level": "gray_box"}
    doc["scope"]["accounts"] = [{"id": "deploy", "target": "juice-shop.lab.test", "role": "user", "credential_ref": "deploy",
                                 "signin": ACCOUNT_SIGNIN}]
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


def test_approve_call_writes_nothing_for_an_account_outside_the_id_pattern(account_lab, keys, tmp_path, capsys):
    # A sign-in call whose account is outside the id pattern is refused, prints nothing on standard output and writes
    # no approval. Its dry run refuses it first, since no account of the scope can have such an id; approval.sign's own
    # refusal (ACCOUNT_REFUSED) stands behind it and is held by test_an_approval_is_never_signed_for_an_account_outside_the_id_pattern.
    call, out = tmp_path / "signin.json", tmp_path / "approval.json"
    listed = file_call(account_lab, keys, dict(SIGNIN_CALL, account="deploy"))
    for value in BAD_ACCOUNTS:
        call.write_text(json.dumps(dict(listed, account=value)))
        assert cli.main(["approve", "--scope", str(account_lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 2
        said = capsys.readouterr()
        # No id at all is refused as NO_ACCOUNT, a string outside the pattern as ACCOUNT_UNLISTED; neither quotes it.
        reason = run.NO_ACCOUNT if not isinstance(value, str) or not value else run.ACCOUNT_UNLISTED
        assert said.out == "" and reason in said.err, said.err
        assert not (isinstance(value, str) and value.strip() and value.strip() in said.err.replace(reason, ""))
        assert not out.exists()


# knight approve --call prints the account the approval signs, on its own line after what it signed. A call
# with no account names none (test_approve_call_with_no_account_names_none). The signed document holds
# the account.
def test_approve_call_names_the_account_it_signs(account_lab, keys, tmp_path, capsys):
    call, out = tmp_path / "signin.json", tmp_path / "approval.json"
    call.write_text(json.dumps(file_call(account_lab, keys, dict(SIGNIN_CALL, account="deploy"))))
    assert cli.main(["approve", "--scope", str(account_lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    signed = json.loads(out.read_text())
    assert signed["account"] == "deploy"
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "signin on juice-shop.lab.test as account deploy:" and profile.args_sha256(quoted(lines)) == signed["args_sha256"]
    assert lines[-2:] == [f"approved signin on juice-shop.lab.test for run r1 until {signed['expires']}; wrote {out}", "  account deploy"]


def test_approve_call_with_no_account_names_none(lab, keys, tmp_path, capsys):
    call, out = tmp_path / "zap.json", tmp_path / "approval.json"
    call.write_text(json.dumps(file_call(lab, keys, ZAP_CALL)))
    assert cli.main(["approve", "--scope", str(lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    signed = json.loads(out.read_text())
    assert "account" not in signed
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "zap on juice-shop.lab.test:" and not [line for line in lines if "account" in line]
    assert lines[-1] == f"approved zap on juice-shop.lab.test for run r1 until {signed['expires']}; wrote {out}"


# --- the owner of a two-account read ---------------------------------------------------------
# An approval binds the call's owner_account as it binds its account: one signed for owner A, or for no owner, never
# covers the same call naming another owner or none, the owner is held to the account id pattern, and the signer is
# shown both accounts. Each test below failed before: approval.BOUND held no owner_account.

SWAP_CALL = dict(CALL, account="other", owner_account="owner")


def test_an_approval_binds_the_owner_account():
    assert "owner_account" in approval.BOUND


def test_an_approval_for_one_owner_covers_that_swap_and_no_other(keys):
    signed = approval.sign(dict(SWAP_CALL), "operator-1", keys[0])
    assert signed["owner_account"] == "owner"
    assert approval.verify(signed, dict(SWAP_CALL), "operator-1", keys[1])["owner_account"] == "owner"
    with pytest.raises(approval.ApprovalError, match="approval owner_account is not the one the call names"):
        approval.verify(signed, dict(SWAP_CALL, owner_account="stepped"), "operator-1", keys[1])
    with pytest.raises(approval.ApprovalError, match="approval owner_account is not the one the call names"):
        approval.verify(signed, dict(CALL, account="other"), "operator-1", keys[1])
    unowned = approval.sign(dict(CALL, account="other"), "operator-1", keys[0])
    with pytest.raises(approval.ApprovalError, match="approval owner_account is not the one the call names"):
        approval.verify(unowned, dict(SWAP_CALL), "operator-1", keys[1])


@pytest.mark.parametrize("value", BAD_ACCOUNTS, ids=repr)
def test_an_approval_is_never_signed_for_an_owner_outside_the_id_pattern(keys, value):
    with pytest.raises(approval.ApprovalError) as refused:
        approval.sign(dict(SWAP_CALL, owner_account=value), "operator-1", keys[0])
    assert str(refused.value) == ACCOUNT_REFUSED


def test_the_summary_names_the_owner_beside_the_account():
    assert approval.summary(dict(SUMMARY_FIELDS, account="other", owner_account="owner")) == (
        "approve infra/metasploit/check on juice-shop.lab.test as account other, reading what account owner owns, "
        "for run r1 of lab-001, args aaaaaaaaaaaa, exec eeeeeeeeeeee, until 2026-12-01T00:10:00Z"
    )


# knight approve --call prints the owner a two-account read signs for, on its own line after the
# account. Failed before: the swap profile did not exist and approve printed no owner.
@pytest.fixture
def swap_lab(tmp_path, keys):
    """The example lab scope listing the test accounts deploy and owner on one sign-in step, signed with the test's key."""
    import yaml

    path = tmp_path / "swap.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["knowledge"] = {"level": "gray_box"}
    doc["scope"]["accounts"] = [
        {"id": "deploy", "target": "juice-shop.lab.test", "role": "user", "credential_ref": "deploy", "signin": copy.deepcopy(ACCOUNT_SIGNIN)},
        {"id": "owner", "target": "juice-shop.lab.test", "role": "owner", "credential_ref": "owner", "signin": copy.deepcopy(ACCOUNT_SIGNIN)},
    ]
    # The one object a swap may read (the run loop holds a swap to the signed list).
    doc["scope"]["access_control"] = [{"target": "juice-shop.lab.test", "scheme": ACCOUNT_SIGNIN.get("scheme", "https"), "port": ACCOUNT_SIGNIN["port"],
                                       "path": "/api/notes/1", "account": "deploy", "owner_account": "owner", "marker": "knight-lab-note-of-owner"}]
    # One sign-in step for both, as two deep copies: one object written twice is dumped as a YAML anchor and an alias,
    # which a scope may not hold (scope.load).
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


def test_approve_call_names_the_owner_account_it_signs(swap_lab, keys, tmp_path, capsys):
    call, out = tmp_path / "swap.json", tmp_path / "approval.json"
    swap = dict(SIGNIN_CALL, profile="swap", account="deploy", owner_account="owner",
                inputs={"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"})
    call.write_text(json.dumps(file_call(swap_lab, keys, swap)))
    assert cli.main(["approve", "--scope", str(swap_lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    signed = json.loads(out.read_text())
    assert (signed["account"], signed["owner_account"]) == ("deploy", "owner")
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "signin on juice-shop.lab.test as account deploy, reading what account owner owns:"
    # What it reads stands before the signature, once, and the command line above it holds both.
    assert lines[-5:] == ["  object /api/notes/1", "  marker knight-lab-note-of-owner",
                          f"approved signin on juice-shop.lab.test for run r1 until {signed['expires']}; wrote {out}", "  account deploy",
                          "  owner account owner"]
    assert {'    "/api/notes/1"', '    "knight-lab-note-of-owner"'} <= set(lines[1:-5])


def test_approve_shows_a_swaps_object_and_marker_on_their_own_lines_and_nothing_for_another_call():
    # knight approve --call and --plan print what a signature lets a two-account read read.
    inputs = {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}
    assert cli._swap_lines(inputs, True, "    ") == ["    object /api/notes/1", "    marker knight-lab-note-of-owner"]
    assert cli._swap_lines(inputs, False, "  ") == [] and cli._swap_lines(None, True, "  ") == []
    # Shown as the terminal shows any text the call carries: a control character cannot redraw the line.
    assert cli._swap_lines(dict(inputs, object="/a\x1b[2Kb"), True, "") == [f"object {cli.t('/a' + chr(27) + '[2Kb')}", "marker knight-lab-note-of-owner"]


# An approval binds a path a call asks by its hash alone, and knight approve showed none
# before the signature, so a person signed for /admin/reset?confirm=1 unseen. It shows every object_path input before
# anything is signed, for one call and for a plan. Each test below failed before, the page and the upgrade's socket alike.
PATH_CALLS = {
    "page": ({"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "param-finder", "profile": "guess", "target": "juice-shop.lab.test",
              "inputs": {"scheme": "http", "port": 3000, "page": "/shop?confirm=1"}}, "param-finder on juice-shop.lab.test:  page /shop?confirm=1"),
    "socket": (dict(SIGNIN_CALL, profile="upgrade", account="deploy", inputs={"scheme": "http", "port": 3000, "socket": "/ws?room=1"}),
               "signin on juice-shop.lab.test:  socket /ws?room=1"),
}


@pytest.fixture
def path_lab(tmp_path, keys):
    """The example lab scope, its target marked staging, with a test account whose session is a cookie sent as itself."""
    import yaml

    path = tmp_path / "paths.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["knowledge"] = {"level": "gray_box"}
    doc["scope"]["environments"] = [{"target": "juice-shop.lab.test", "environment": "staging"}]
    doc["scope"]["accounts"] = [{"id": "deploy", "target": "juice-shop.lab.test", "role": "user", "credential_ref": "deploy",
                                 "signin": dict(ACCOUNT_SIGNIN, session={"kind": "cookie", "name": "token"})}]
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, keys[0])
    return path


@pytest.mark.parametrize("name", list(PATH_CALLS))
def test_approve_call_shows_the_path_a_call_asks_before_the_signature(path_lab, keys, tmp_path, capsys, monkeypatch, name):
    body, line = PATH_CALLS[name]
    call, out = tmp_path / "call.json", tmp_path / "approval.json"
    call.write_text(json.dumps(file_call(path_lab, keys, body)))
    capsys.readouterr()
    seen = []
    real = approval.sign
    monkeypatch.setattr(approval, "sign", lambda *a, **k: seen.append(capsys.readouterr().out) or real(*a, **k))
    assert cli.main(["approve", "--scope", str(path_lab), "--key", str(keys[0]), "--call", str(call), "--out", str(out)]) == 0
    # The path first, then the command line as a whole.
    assert len(seen) == 1 and seen[0].startswith(line + "\n") and out.exists()


def test_approve_plan_shows_the_path_each_of_its_calls_asks_before_the_signature(path_lab, keys, tmp_path, capsys, monkeypatch):
    # The planner proposes neither call today, so the plan is made by hand and batch.sign, whose own tests hold when it
    # calls before_signing, is stood in for. A rank that is not signed for is not shown.
    jobs = [body for body, _ in PATH_CALLS.values()] + [ZAP_CALL, PATH_CALLS["page"][0]]
    doc = {"candidates": [dict(job, rank=rank) for rank, job in enumerate(jobs, 1)]}
    seen = []

    def sign(*args, before_signing, **kwargs):
        before_signing([1, 2, 3])
        seen.append(capsys.readouterr().out)
        return {"items": [], "plan_sha256": "a" * 64, "plan_entry": 1, "expires": "later"}

    monkeypatch.setattr(cli, "_read_plan", lambda path: doc)
    monkeypatch.setattr(cli.batch, "sign", sign)
    assert cli.main(["approve", "--scope", str(path_lab), "--key", str(keys[0]), "--pub", str(keys[1]), "--plan", "p.json", "--run-id", "r1",
                     "--out", str(tmp_path / "batch.json")]) == 0
    (said,) = seen
    assert [line for line in said.splitlines() if line.startswith("  rank ")] == ["  rank 1:  page /shop?confirm=1", "  rank 2:  socket /ws?room=1"]


def test_every_path_a_profile_takes_is_shown_to_the_person_who_signs():
    # Every profile file is asked, so the next one that takes a path cannot forget it.
    import yaml

    found = set()
    for file in sorted((ROOT / "profiles").rglob("*.yaml")):
        lane, (tool, _, prof) = file.parent.name, file.stem.partition(".")
        names = [n for n, spec in (yaml.safe_load(file.read_text(encoding="utf-8")).get("inputs") or {}).items() if spec["type"] == "object_path"]
        if not names:
            continue
        inputs = inputs_for(lane, tool, prof)
        shown = cli._signed_shown({"lane": lane, "tool": tool, "profile": prof, "inputs": inputs})
        # A path with a default is shown as the call will ask it, though the call leaves it out.
        asked = profile.load(lane, tool, catalog_profile=prof or None).values(inputs)
        assert shown == "".join(f"  {name} {asked[name]}" for name in sorted(names)), file.name
        found |= {f"{file.stem}:{name}" for name in names}
    assert found >= {"ffuf.dir:base", "ffuf.params:page", "param-finder.guess:page", "signin.seed:object", "signin.swap:object", "signin.upgrade:socket"}
    assert cli._signed_shown(ZAP_CALL) == "" and cli._signed_shown(None) == "" and cli._signed_shown(BROWSE_CALL) == f"  steps {BROWSE_WORD}"
