"""The signed phone callback (src/knight/callback.py, decision 0030, OQ6).

In letter mode the operator calls the client back on a number the client publishes, asks whether the person who
signed the letter has the authority to authorize the test, and records the answer with `knight authorize callback`.
The record is signed with the operator's key (and a passkey when the scope lists approvers) over a statement that
names the engagement and the hash of the scope's summary, so a record for another scope, or an older one a later
record withdrew, never counts. Who confirmed, their title, who called, the number and where it is published are sealed
under the engagement's evidence key, and the chain keeps only their salted hash, so each record needs the engagement
keyed first (test_authorize.keyed). All names and numbers here are fictional.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import io
import json
import os
import re
import sys
from datetime import UTC, datetime, timedelta

import pytest
import yaml

import anchorfix
import pairfix
from fakedns import World
from knight import anchor, audit, authorize, callback, cli, keystore, passkey, paths, records, scope, signer
from softauth import SoftAuthenticator
from test_authorize import keyed, letter

FIELDS = {
    "confirmed_by": "Example Officer",
    "title": "Chief Information Security Officer",
    "called_by": "Example Operator",
    "number": "+1 555 0100",
    "published_at": "https://www.example.com/contact",
    "when": "2026-10-12T09:30:00+00:00",
    "channel": "voice",
    "outcome": "confirmed",
}
# The fields a record keeps sealed, and the ones its signed statement and the chain keep in clear.
PERSONAL = ("confirmed_by", "title", "called_by", "number", "published_at")
CLEAR = ("when", "channel", "outcome")
PINNED = "is not the key the anchor pins"


def signed(tmp_path, sc, auth=None, name="scope.yaml"):
    """`sc` written and signed with a key pair made in `tmp_path`, with one passkey approver when `auth` is given: (path, private, public)."""
    path = tmp_path / name
    path.write_text(yaml.safe_dump({"scope": sc}))
    key, pub = tmp_path / "op.key", tmp_path / "op.pub"
    if not key.exists():
        scope.generate_key(key, pub)
    if auth is not None:
        scope.add_approver(path, auth.approver("laptop"))
    scope.sign(path, key, auth.signer() if auth is not None else None)
    return path, key, pub


def record(key, pub, verified, **fields):
    keyed("eng-1", verified)
    return callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS | fields)


def signed_fields(**more) -> dict:
    """What a record's statement holds under `authority_check`: the fields kept in clear and the salted hash of the sealed ones."""
    return {name: FIELDS[name] for name in CLEAR} | {"personal_sha256": "c" * 64} | more


def test_a_callback_record_is_signed_and_chained(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    entry = record(key, pub, verified)
    assert entry["kind"] == callback.KIND == "authority_check"
    said = json.loads(entry["data"]["statement"])
    digest = said["authority_check"]["personal_sha256"]
    assert said == {
        "kind": "knight.authority_check.v2",
        "engagement": "eng-1",
        "summary_sha256": authorize.summary_sha256(verified),
        "letter_sha256": "a" * 64,
        "authority_check": signed_fields(personal_sha256=digest),
        "operator": "op",
        "time": said["time"],
    }
    document = entry["data"]["signature"]
    assert isinstance(document, dict) and sorted(document) == ["ed25519", "format", "mldsa65"]
    signer.verify("callback", entry["data"]["statement"].encode(), document, scope.public_pair(pub))
    assert entry["data"]["fields"] == said["authority_check"]
    assert audit.verify(audit.chain_path("eng-1")) == entry["seq"] + 1
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == entry["seq"]
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": entry["seq"], "at": FIELDS["when"]}


def test_a_callback_for_an_id_that_differs_only_by_case_is_refused_as_a_callback_error(tmp_path):
    # The same through a caller. Failed before its fix: keystore.ensure raised a bare audit.AuditError
    # for an id that differs only by case from an existing engagement's, and callback.record catches KeystoreError
    # alone, so the command ended in a traceback. Of the three callers that catch KeystoreError alone, this is the
    # one the new error reached: run.execute stops at audit.halted and osint.execute at its first chain write, each
    # before the writer card, and each raises that AuditError itself, on main too (traced 2026-11-16).
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    record(key, pub, verified)
    before = audit.chain_path("eng-1").read_bytes()
    with pytest.raises(callback.CallbackError, match="it cannot be used: the audit chain of ENG-1 does not verify: engagement id 'ENG-1' differs only by case"):
        callback.record("ENG-1", "op", key, pub, verified_scope={**verified, "engagement": "ENG-1"}, fields=FIELDS)
    assert audit.chain_path("eng-1").read_bytes() == before


def test_the_entry_holds_the_signer_and_never_the_assertion(tmp_path):
    owner = SoftAuthenticator()
    path, key, pub = signed(tmp_path, letter(), owner)
    verified = scope.verify(path, pub)
    made = []

    def sign(document, approvers, summary):
        made.append(summary)
        return owner.assertion(document)

    keyed("eng-1", verified)
    entry = callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS, passkey_signer=sign)
    signer = entry["data"]["signer"]
    assert signer["kind"] == passkey.WEBAUTHN and signer["name"] == "laptop"
    text = json.dumps(entry)
    assert "authenticator_data" not in text and "client_data_json" not in text
    assert made and "phone callback" in made[0] and "eng-1" in made[0]
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True


def test_pinned_approvers_refuse_the_key_file_alone(tmp_path):
    owner = SoftAuthenticator()
    path, key, pub = signed(tmp_path, letter(), owner)
    verified = scope.verify(path, pub)
    with pytest.raises(callback.CallbackError, match="needs a passkey signature from a listed approver to record the phone callback"):
        record(key, pub, verified)
    assert not audit.chain_path("eng-1").exists() or not [e for e in audit.entries("eng-1") if e["kind"] == callback.KIND]


@pytest.mark.parametrize("unpinned", ["private", "public"])
def test_an_unpinned_operator_key_is_refused_by_the_anchor(tmp_path, monkeypatch, unpinned):
    owner = (tmp_path / "owner.key", tmp_path / "owner.pub")
    agent = (tmp_path / "agent.key", tmp_path / "agent.pub")
    scope.generate_key(*owner)
    scope.generate_key(*agent)
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump({"scope": letter()}))
    scope.sign(path, owner[0])
    verified = scope.verify(path, owner[1])
    # A record the agent signed for itself before the anchor counted then, and counts for nothing once it is pinned.
    keyed("eng-1", verified)
    callback.record("eng-1", "op", agent[0], agent[1], verified_scope=verified, fields=FIELDS)
    assert callback.standing(audit.entries("eng-1"), verified, agent[1])["confirmed"] is True
    anchorfix.install(tmp_path, monkeypatch, anchorfix.text(paths.home(), keys=(anchor.fingerprint_file(owner[1]),)))
    assert callback.standing(audit.entries("eng-1"), verified, agent[1])["confirmed"] is False
    before = audit.chain_path("eng-1").read_bytes()
    private, public = (agent[0], owner[1]) if unpinned == "private" else (owner[0], agent[1])
    with pytest.raises(anchor.AnchorError, match=re.escape(f"operator key {anchor.fingerprint_file(agent[1])} {PINNED}")):
        callback.record("eng-1", "op", private, public, verified_scope=verified, fields=FIELDS)
    assert audit.chain_path("eng-1").read_bytes() == before
    # The chain's signer_pair entry is the agent's, written just ahead of the agent's record, and an engagement's chain
    # holds one: a signer_pair entry that does not hold for the operator's pair closes everything after it, so even the
    # owner's own record could count for nothing in this chain (W2, condition 2). It is refused with words before the
    # owner's pair signs anything, and the reason standing names the entry.
    with pytest.raises(callback.CallbackError, match=audit.ANOTHER_PAIR):
        callback.record("eng-1", "op", owner[0], owner[1], verified_scope=verified, fields=FIELDS)
    assert audit.chain_path("eng-1").read_bytes() == before
    entries = audit.entries("eng-1")
    (marker,) = [e for e in entries if e["kind"] == audit.SIGNER_PAIR]
    assert callback.held(entries, verified, owner[1]) is None
    state = callback.standing(entries, verified, owner[1])
    assert state["confirmed"] is False and f"the signer_pair entry {marker['seq']} does not verify for the operator's pair" in state["reason"]


def test_a_record_for_another_summary_does_not_count(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    entry = record(key, pub, verified)
    wider, _, _ = signed(tmp_path, letter(targets=("app.example.test", "www.example.test")), name="wider.yaml")
    other = scope.verify(wider, pub)
    assert authorize.summary_sha256(other) != authorize.summary_sha256(verified)
    assert callback.held(audit.entries("eng-1"), other, pub) is None
    state = callback.standing(audit.entries("eng-1"), other, pub)
    assert state["confirmed"] is False and "for this scope's summary" in state["reason"]
    # The record still stands for the scope it names.
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": entry["seq"], "at": FIELDS["when"]}
    # Without the operator's key nothing counts.
    assert callback.standing(audit.entries("eng-1"), verified, None)["confirmed"] is False


def test_a_later_not_confirmed_record_withdraws(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    record(key, pub, verified)
    later = record(key, pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == later["seq"]
    state = callback.standing(audit.entries("eng-1"), verified, pub)
    assert state == {"confirmed": False, "reason": f"the phone callback recorded at audit chain entry {later['seq']} did not confirm the signer's authority"}
    # A record nobody signed with the operator's key, or one whose data says other than its statement, decides nothing.
    forged = dict(later["data"], fields=later["data"]["fields"] | {"outcome": "confirmed"})
    audit.append("eng-1", callback.KIND, forged)
    audit.append("eng-1", callback.KIND, dict(forged, signature="00" * 64))
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    again = record(key, pub, verified, when="2026-10-13T09:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": again["seq"], "at": "2026-10-13T09:00:00+00:00"}


def forge(verified, signature) -> dict:
    """The data of an `authority_check` entry that says everything a confirming record says, signed by `signature(statement)`."""
    said = {"kind": callback.STATEMENT, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64, "authority_check": signed_fields(), "operator": "op", "time": audit._now()}
    statement = json.dumps(said, sort_keys=True)
    return {"operator": "op", "summary_sha256": said["summary_sha256"], "statement": statement, "signature": signature(statement.encode()),
            "signer": {"kind": passkey.ED25519}, "fields": signed_fields()}


@pytest.mark.parametrize("by", ["another key", "zeros"])
def test_a_confirmation_the_operator_key_did_not_sign_never_counts(tmp_path, by):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    # Right engagement, summary, letter and fields, so only the signature tells it from a real record.
    if by == "another key":
        data = forge(verified, lambda statement: pairfix.as_written("eng-1", "callback", statement, other[0]))
    else:
        data = forge(verified, lambda statement: "00" * 64)
    audit.append("eng-1", callback.KIND, data)
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub) is None
    sha = authorize.summary_sha256(verified)[:16]
    assert callback.standing(entries, verified, pub) == {
        "confirmed": False, "reason": f"the audit chain holds no phone callback record for this scope's summary {sha} signed with the operator's key"}
    # What the gate reads: letter mode is refused.
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    # The same statement signed with the operator's key counts, so the signature was all that kept it out.
    good = audit.append("eng-1", callback.KIND, dict(data, signature=pairfix.as_written("eng-1", "callback", data["statement"].encode(), key)))
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": good["seq"], "at": FIELDS["when"]}


def test_a_replayed_older_confirmation_never_beats_a_later_withdrawal(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    first = record(key, pub, verified, when="2026-10-12T09:30:00+00:00")
    withdrawn = record(key, pub, verified, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    # Someone who can append to the chain copies the first record, validly signed, after the withdrawal.
    replayed = audit.append("eng-1", callback.KIND, first["data"])
    assert replayed["seq"] > withdrawn["seq"]
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub)["seq"] == withdrawn["seq"]
    assert callback.standing(entries, verified, pub) == {
        "confirmed": False, "reason": f"the phone callback recorded at audit chain entry {withdrawn['seq']} did not confirm the signer's authority"}
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    # A call made after the withdrawal that confirms the authority again does count.
    again = record(key, pub, verified, when="2026-10-14T10:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": again["seq"], "at": "2026-10-14T10:00:00+00:00"}
    # Times are compared as instants: a withdrawal at the same instant written in another zone ties, and a tie never confirms.
    audit.append("eng-1", callback.KIND, first["data"])
    record(key, pub, verified, outcome="not_confirmed", when="2026-10-14T05:00:00-05:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False


@pytest.mark.parametrize("order", [("confirmed", "not_confirmed"), ("not_confirmed", "confirmed")])
def test_two_records_of_the_same_call_time_never_confirm(tmp_path, order):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    for outcome in order:
        record(key, pub, verified, outcome=outcome)
    state = callback.standing(audit.entries("eng-1"), verified, pub)
    assert state["confirmed"] is False and "did not confirm" in state["reason"]


def test_a_callback_in_the_future_is_refused(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    soon = (datetime.now(UTC) + timedelta(hours=1)).isoformat(timespec="seconds")
    with pytest.raises(callback.CallbackError, match="is in the future"):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS | {"when": soon})
    assert not audit.chain_path("eng-1").exists()


BAD = [
    ("confirmed_by", ""),
    ("confirmed_by", "   "),
    ("confirmed_by", "Example\nOfficer"),
    ("title", ""),
    ("called_by", ""),
    ("called_by", "x" * 257),
    ("number", "555-CALL"),
    ("number", "12345"),
    ("number", "1" * 21),
    ("number", "+-() ."),
    ("published_at", "website"),
    ("when", "2026-10-12"),
    ("when", "2026-10-12T09:30:00"),
    ("when", "yesterday"),
    ("channel", "email"),
    ("channel", ""),
    ("outcome", "yes"),
    ("outcome", "Confirmed"),
]


@pytest.mark.parametrize(("field", "bad"), BAD)
def test_each_field_is_validated(tmp_path, field, bad):
    with pytest.raises(callback.CallbackError, match=re.escape(field)):
        callback.validate(FIELDS | {field: bad})
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    with pytest.raises(callback.CallbackError):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS | {field: bad})
    assert not audit.chain_path("eng-1").exists()


def test_the_fields_are_exactly_the_named_ones():
    assert callback.FIELDS == ("confirmed_by", "title", "called_by", "number", "published_at", "when", "channel", "outcome")
    assert callback.validate(FIELDS) == FIELDS
    for good in ("+44 (0)20 7946 0000", "555.0100", "+1-555-0100"):
        callback.validate(FIELDS | {"number": good})
    for channel in ("voice", "video", "in_person", "other"):
        callback.validate(FIELDS | {"channel": channel})
    callback.validate(FIELDS | {"when": "2026-10-12T04:30:00-05:00", "outcome": "not_confirmed"})
    with pytest.raises(callback.CallbackError, match="missing"):
        callback.validate({k: v for k, v in FIELDS.items() if k != "title"})
    with pytest.raises(callback.CallbackError, match="unknown"):
        callback.validate(FIELDS | {"note": "x"})
    with pytest.raises(callback.CallbackError, match="number"):
        callback.validate(FIELDS | {"number": 5550100})


def test_a_callback_outside_letter_mode_is_refused(tmp_path):
    sc = {**letter(targets=("10.20.0.0/24",)), "authorization": {"mode": "self_owned", "owner_statement": "mine", "owned": [{"range": "10.20.0.0/24", "statement": "home lab"}]}}
    path, key, pub = signed(tmp_path, sc)
    verified = scope.verify(path, pub)
    with pytest.raises(callback.CallbackError, match="only in letter mode"):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS)
    path, key, pub = signed(tmp_path, letter(), name="letter.yaml")
    verified = scope.verify(path, pub)
    with pytest.raises(callback.CallbackError, match="'eng-1', not 'eng-2'"):
        callback.record("eng-2", "op", key, pub, verified_scope=verified, fields=FIELDS)
    assert not audit.chain_path("eng-1").exists() and not audit.chain_path("eng-2").exists()
    assert callback.standing([], {**verified, "authorization": {"mode": "internal"}}, pub) is None


def fields_fd(**more) -> str:
    """The callback's personal fields as one JSON object on the read end of a pipe, as a script gives them to
    `--fields-fd`, with `more` merged in: the descriptor's number. The command reads it and closes it."""
    read, write = os.pipe()
    os.write(write, json.dumps({name: FIELDS[name] for name in PERSONAL} | more).encode())
    os.close(write)
    return str(read)


def test_knight_authorize_callback_end_to_end(tmp_path, capsys):
    path, key, pub = signed(tmp_path, letter())
    keyed("eng-1", scope.verify(path, pub))

    def argv(*more: str) -> list[str]:
        return ["authorize", "callback", str(path), "--pub", str(pub), "--key", str(key), "--fields-fd", fields_fd(), "--when", FIELDS["when"], *more]

    assert cli.main(argv("--channel", "voice", "--outcome", "confirmed")) == 0
    out = capsys.readouterr().out
    verified = scope.verify(path, pub)
    state = callback.standing(audit.entries("eng-1"), verified, pub)
    assert state["confirmed"] is True
    assert f"recorded the phone callback for eng-1 at audit chain entry {state['entry']}" in out and "signed with the key file" in out
    assert authorize.summary_sha256(verified)[:16] in out
    # A bad field is refused before anything is signed.
    assert cli.main(argv("--channel", "email", "--outcome", "confirmed")) == 2
    assert "channel" in capsys.readouterr().err
    assert cli.main(argv("--channel", "voice", "--outcome", "not_confirmed")) == 0
    assert "did not confirm" in capsys.readouterr().out
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False


def _callback_argv(path, key, pub):
    keyed("eng-1", scope.verify(path, pub))
    return ["authorize", "callback", str(path), "--pub", str(pub), "--key", str(key), "--fields-fd", fields_fd(), "--when", FIELDS["when"],
            "--channel", "voice", "--outcome", "confirmed"]


def test_the_callback_command_says_calls_are_refused_only_when_its_withdrawal_decides(tmp_path, capsys):
    # R2 review: a not_confirmed record always printed that letter mode calls are refused from now on, though the
    # record with the latest signed call time decides (callback.held). Failed before: an older call that did not
    # confirm printed it while a later confirmation still let the calls run.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)

    def call(outcome: str, when: str) -> str:
        argv = _callback_argv(path, key, pub)
        argv[argv.index("--when") + 1] = when
        argv[argv.index("--outcome") + 1] = outcome
        assert cli.main(argv) == 0
        return capsys.readouterr().out

    refused = "letter mode calls for this scope are refused from now on, and a run in progress stops at its next recheck"
    call("confirmed", "2026-10-12T09:30:00+00:00")
    confirmed = callback.standing(audit.entries("eng-1"), verified, pub)["entry"]
    out = call("not_confirmed", "2026-10-12T08:00:00+00:00")
    assert refused not in out
    assert (f"this record does not decide: the phone callback recorded at audit chain entry {confirmed} has a later call time "
            "(2026-10-12T09:30:00+00:00) and confirmed the signer's authority, so letter mode calls for this scope still run") in out
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True
    out = call("not_confirmed", "2026-10-12T10:00:00+00:00")
    assert refused in out and "does not decide" not in out
    deciding = callback.held(audit.entries("eng-1"), verified, pub)["seq"]
    out = call("not_confirmed", "2026-10-12T09:45:00+00:00")
    assert refused not in out
    assert (f"this record does not decide: the phone callback recorded at audit chain entry {deciding} has a later call time "
            "(2026-10-12T10:00:00+00:00) and did not confirm the signer's authority, so letter mode calls for this scope stay refused") in out


def _no_authenticator(monkeypatch):
    from knight import authenticator

    def signer(method):
        def sign(document, approvers, summary):
            raise passkey.PasskeyError("no authenticator answered")

        return sign

    monkeypatch.setattr(authenticator, "signer", signer)


# R1 review: --no-passkey on knight authorize callback, as on every other command that takes it. Failed before (as a
# mutant): the flag's own refusal replaced with `pass`, and the key-file path with approvers listed, had no test.
def test_a_callback_with_no_passkey_is_refused_where_the_scope_needs_a_passkey(tmp_path, monkeypatch, capsys):
    path, key, pub = signed(tmp_path, letter(), SoftAuthenticator())
    _no_authenticator(monkeypatch)
    assert cli.main([*_callback_argv(path, key, pub), "--no-passkey"]) == 2
    assert "this scope does not accept the key file alone; drop --no-passkey" in capsys.readouterr().err
    assert not audit.chain_path("eng-1").exists() or not [e for e in audit.entries("eng-1") if e["kind"] == callback.KIND]


def test_a_callback_with_no_passkey_signs_with_the_key_file_where_the_scope_allows_it(tmp_path, monkeypatch, capsys):
    path, key, pub = signed(tmp_path, {**letter(), "approval_signers": ["webauthn", "pair"]}, SoftAuthenticator())
    _no_authenticator(monkeypatch)
    assert cli.main([*_callback_argv(path, key, pub), "--no-passkey"]) == 0
    assert "signed with the key file" in capsys.readouterr().out
    (entry,) = [e for e in audit.entries("eng-1") if e["kind"] == callback.KIND]
    assert entry["data"]["signer"]["kind"] == passkey.PAIR
    assert callback.standing(audit.entries("eng-1"), scope.verify(path, pub), pub)["confirmed"] is True


# Each test below failed before its fix.


def test_a_withdrawal_under_another_summary_of_the_letter_withdraws_every_summary(tmp_path):
    # The callback confirms the authority of the letter's signer, a fact about the letter and the engagement. Failed
    # before: a not_confirmed counted only for the summary it was recorded against, so a copy of an older scope ran on.
    path, key, pub = signed(tmp_path, letter())
    first = scope.verify(path, pub)
    record(key, pub, first)
    wider, _, _ = signed(tmp_path, letter(targets=("app.example.test", "www.example.test")), name="wider.yaml")
    second = scope.verify(wider, pub)
    assert authorize.summary_sha256(second) != authorize.summary_sha256(first)
    withdrawn = record(key, pub, second, outcome="not_confirmed", when="2026-10-13T08:00:00+00:00")
    for verified in (first, second):
        assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == withdrawn["seq"]
        assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    assert callback.standing(audit.entries("eng-1"), first, pub)["reason"] == (
        f"the phone callback recorded at audit chain entry {withdrawn['seq']} did not confirm the signer's authority, recorded for another "
        "summary of the same letter, and a withdrawal holds for every summary of the letter")
    assert World().prover(public_key=pub).attach(first, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    # A confirmation counts only for its own summary, and only when its call came after every withdrawal of the letter.
    record(key, pub, second, when="2026-10-13T09:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), first, pub)["confirmed"] is False
    assert callback.standing(audit.entries("eng-1"), second, pub)["confirmed"] is True
    record(key, pub, first, when="2026-10-13T08:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), first, pub)["confirmed"] is False
    again = record(key, pub, first, when="2026-10-13T10:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), first, pub) == {"confirmed": True, "entry": again["seq"], "at": "2026-10-13T10:00:00+00:00"}
    # A withdrawal under another letter's scope withdraws nothing of this letter.
    other, _, _ = signed(tmp_path, letter(letter_sha256="b" * 64), name="other.yaml")
    record(key, pub, scope.verify(other, pub), outcome="not_confirmed", when="2026-10-14T08:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), first, pub)["confirmed"] is True


@pytest.mark.parametrize("tagged", [False, True], ids=["as-signed", "with-the-tag"])
def test_a_scope_signature_never_reads_as_a_callback_record(tmp_path, tagged):
    # The operator's key also signs scopes, over sorted JSON, and scope.sign checks no schema. Failed before: a scope
    # that carried the callback's keys, once signed, could be appended as a confirmed callback record.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    crafted = {**letter(), "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64, "authority_check": signed_fields(),
               "time": "2026-10-12T09:31:00+00:00", **({"kind": callback.STATEMENT} if tagged else {})}
    other, _, _ = signed(tmp_path, crafted, name="crafted.yaml")
    statement = scope.canonical_bytes(scope.load(other)).decode()
    # The scope's `.sig` is the pair's format 2 document. Its Ed25519 half signs the scope label and the pair's
    # binding ahead of the bytes, so it no longer verifies over the bare statement; it is appended as the record's
    # signature all the same, in the form an entry from before the pair holds.
    document = signer.parse_document(scope.signature_path(other).read_text(encoding="ascii"))
    signer.verify("scope", statement.encode(), document, scope.public_pair(pub))
    signature = base64.b64decode(document[signer.ED25519])
    with pytest.raises(signer.SignerError):
        signer.verify_classical("callback", statement.encode(), {"format": 1, signer.ED25519: document[signer.ED25519]}, scope.public_pair(pub).ed25519)
    audit.append("eng-1", callback.KIND, {"operator": "op", "summary_sha256": authorize.summary_sha256(verified), "statement": statement,
                                          "signature": signature.hex(), "signer": {"kind": passkey.ED25519}, "fields": signed_fields()})
    assert callback.held(audit.entries("eng-1"), verified, pub) is None
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False


# R2 review, tests: each test below pins what the code already does and killed the mutant its comment names.


def test_a_statement_missing_one_of_its_keys_never_reads_as_a_callback_record(tmp_path):
    # A statement holds exactly STATEMENT_KEYS. Killed the mutant that refuses only a statement with a key too many.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    sha = authorize.summary_sha256(verified)
    said = {"kind": callback.STATEMENT, "engagement": "eng-1", "summary_sha256": sha, "letter_sha256": "a" * 64, "authority_check": signed_fields(), "operator": "op"}

    def append(statement: dict) -> dict:
        text = json.dumps(statement, sort_keys=True)
        signature = pairfix.as_written("eng-1", "callback", text.encode(), key)
        return audit.append("eng-1", callback.KIND, {"operator": "op", "summary_sha256": sha, "statement": text, "signature": signature,
                                                     "signer": {"kind": passkey.ED25519}, "fields": signed_fields()})

    append(said)
    assert callback.held(audit.entries("eng-1"), verified, pub) is None
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    # With its time it reads as a record, so the missing key alone refused it.
    whole = append({**said, "time": "2026-10-12T09:31:00+00:00"})
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == whole["seq"]


def test_of_two_confirmations_of_the_same_call_time_the_later_in_the_chain_decides(tmp_path):
    # Killed the mutant that keeps the earlier of two records that rank alike.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    record(key, pub, verified)
    second = record(key, pub, verified)
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": second["seq"], "at": FIELDS["when"]}


# --- 3A PR3: the officer's details sealed under the engagement key (owner decision B) -----------------------------
# Who confirmed, their title, who called, the number and where it is published are kept only in an object sealed to the
# engagement's evidence key; the chain keeps the salted hash of that object. Each test below failed before the change.


def _sign_statement(key, said: dict, fields: dict) -> dict:
    """An `authority_check` entry's data for statement `said`, signed with the operator's key, holding `fields` as its data's fields."""
    text = json.dumps(said, sort_keys=True)
    return {"operator": "op", "summary_sha256": said["summary_sha256"], "statement": text, "signature": pairfix.as_written("eng-1", "callback", text.encode(), key),
            "signer": {"kind": passkey.ED25519}, "fields": fields}


def test_the_officer_fields_never_reach_the_chain(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    entry = record(key, pub, verified)
    said = json.loads(entry["data"]["statement"])
    assert said["kind"] == "knight.authority_check.v2"
    assert set(said["authority_check"]) == {*CLEAR, "personal_sha256"}
    assert entry["data"]["fields"] == said["authority_check"]
    assert {name: said["authority_check"][name] for name in CLEAR} == {name: FIELDS[name] for name in CLEAR}
    # No file under the Knight home holds a personal field in clear: not the chain, and not anything written beside it.
    held = [p for p in paths.home().rglob("*") if p.is_file()]
    assert audit.chain_path("eng-1") in held
    for p in held:
        data = p.read_bytes()
        for name in PERSONAL:
            assert FIELDS[name].encode() not in data, f"{name} in clear in {p.name}"
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": entry["seq"], "at": FIELDS["when"]}


def test_the_sealed_fields_open_with_the_engagement_key_and_match_the_signed_hash(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    entry = record(key, pub, verified)
    body = records.open("eng-1").callback_detail(entry["data"])
    assert set(body) == {"engagement", "salt", *PERSONAL}
    assert body["engagement"] == "eng-1" and re.fullmatch(r"[0-9a-f]{64}", body["salt"])
    assert {name: body[name] for name in PERSONAL} == {name: FIELDS[name] for name in PERSONAL}
    assert hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() == entry["data"]["fields"]["personal_sha256"]
    # A sealed object of this engagement that is not a callback's details, named in its place, is refused.
    other = records.store_evidence("eng-1", json.dumps({"engagement": "eng-1", "question": "q"}, sort_keys=True).encode())
    with pytest.raises(records.RecordError, match="not the details of a phone callback"):
        records.open("eng-1").callback_detail({"fields": {**entry["data"]["fields"], "personal_sha256": other}})
    with pytest.raises(records.RecordError, match="are missing"):
        records.open("eng-1").callback_detail({"fields": {**entry["data"]["fields"], "personal_sha256": "c" * 64}})


def test_the_signed_hash_confirms_no_guessed_officer(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    first = record(key, pub, verified)["data"]["fields"]["personal_sha256"]
    # Someone who guesses every sealed field, and knows the engagement, still cannot confirm the guess from the hash.
    guess = {name: FIELDS[name] for name in PERSONAL}
    for doc in (guess, {"engagement": "eng-1", **guess}):
        for text in (json.dumps(doc, sort_keys=True), json.dumps(doc)):
            assert hashlib.sha256(text.encode()).hexdigest() != first
    # The salt is drawn for each record, so two records of the same call never share a hash.
    second = record(key, pub, verified)["data"]["fields"]["personal_sha256"]
    assert re.fullmatch(r"[0-9a-f]{64}", first) and second != first


def test_a_record_still_decides_once_the_key_is_destroyed(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    entry = record(key, pub, verified)
    assert records.open("eng-1").callback_detail(entry["data"])["confirmed_by"] == FIELDS["confirmed_by"]
    keystore.PassphraseCustody().destroy("eng-1")
    records.forget()
    assert not (records.keys_dir("eng-1") / keystore.WRAPPED).exists()
    assert audit.verify(audit.chain_path("eng-1")) == entry["seq"] + 1
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": entry["seq"], "at": FIELDS["when"]}
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is True
    with pytest.raises(records.RecordError, match="unavailable"):
        records.open("eng-1").callback_detail(entry["data"])


def test_no_evidence_key_refuses_before_anything_is_signed_or_asked(tmp_path, monkeypatch, real_configured):
    # Knight as it ships: passphrase custody, and no key made for the engagement yet.
    owner = SoftAuthenticator()
    path, key, pub = signed(tmp_path, letter(), owner)
    verified = scope.verify(path, pub)
    used, asked = [], []
    real = scope.private_pair
    monkeypatch.setattr(scope, "private_pair", lambda p: used.append(p) or real(p))
    monkeypatch.setattr(keystore, "passphrase_prompt", lambda: lambda new: asked.append(new) or b"x" * 20)

    def sign(document, approvers, summary):
        asked.append(summary)
        return owner.assertion(document)

    with pytest.raises(callback.CallbackError, match=re.escape("knight evidence migrate eng-1")):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS, passkey_signer=sign)
    assert used == [] and asked == []
    assert not [e for e in audit.read("eng-1") if e["kind"] in (callback.KIND, keystore.KEY)]


def test_a_file_custody_key_refuses_the_callback(tmp_path):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    # A key made under file custody for the engagement, as a run under a scope the operator owns would make it.
    keystore.create("eng-1", keystore.FileCustody(), scope={"engagement": "eng-1"})
    before = audit.chain_path("eng-1").read_bytes()
    with pytest.raises(callback.CallbackError, match="made under file custody, which is refused for a letter mode scope"):
        record(key, pub, verified)
    assert audit.chain_path("eng-1").read_bytes() == before


def test_recording_never_asks_for_the_passphrase(tmp_path, monkeypatch, capsys):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    records.forget()

    def never(*args, **kwargs):
        raise AssertionError("recording a phone callback asked for the evidence key")

    monkeypatch.setattr(keystore, "passphrase_prompt", lambda: never)
    monkeypatch.setattr(keystore.PassphraseCustody, "unwrap", never)
    monkeypatch.setattr(keystore, "unwrapped", never)
    assert cli.main(_callback_argv(path, key, pub)) == 0
    assert "the client confirmed the signer's authority" in capsys.readouterr().out
    (entry,) = [e for e in audit.entries("eng-1") if e["kind"] == callback.KIND]
    digest = entry["data"]["fields"]["personal_sha256"]
    assert records.evidence_path("eng-1", keystore.writer_card("eng-1").name_key, digest).exists()


def test_a_record_in_the_v1_format_counts_for_nothing(tmp_path):
    # A record of the format before this change keeps the officer's details in clear in the statement; it is refused,
    # never migrated, so plaintext never decides.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    sha = authorize.summary_sha256(verified)
    said = {"kind": "knight.authority_check.v1", "engagement": "eng-1", "summary_sha256": sha, "letter_sha256": "a" * 64, "authority_check": dict(FIELDS),
            "operator": "op", "time": "2026-10-12T09:31:00+00:00"}
    old = audit.append("eng-1", callback.KIND, _sign_statement(key, said, dict(FIELDS)))
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub) is None
    assert callback.standing(entries, verified, pub) == {
        "confirmed": False,
        "reason": f"the phone callback recorded at audit chain entry {old['seq']} is in the old format, which kept the officer's details in the audit chain, "
                  "so it counts for nothing; record the call again with knight authorize callback"}
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    again = record(key, pub, verified)
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": again["seq"], "at": FIELDS["when"]}


@pytest.mark.parametrize("extra", ["confirmed_by", "title", "called_by", "number", "published_at"])
def test_a_v2_statement_with_a_personal_field_in_clear_counts_for_nothing(tmp_path, extra):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    sha = authorize.summary_sha256(verified)
    said = {"kind": "knight.authority_check.v2", "engagement": "eng-1", "summary_sha256": sha, "letter_sha256": "a" * 64, "operator": "op",
            "time": "2026-10-12T09:31:00+00:00"}

    def append(fields: dict) -> dict:
        return audit.append("eng-1", callback.KIND, _sign_statement(key, {**said, "authority_check": fields}, fields))

    append(signed_fields(**{extra: FIELDS[extra]}))
    # A hash that is not a SHA-256 in lower-case hexadecimal names no sealed object.
    for bad in ("", "c" * 63, "C" * 64, None):
        append(signed_fields(personal_sha256=bad))
    assert callback.held(audit.entries("eng-1"), verified, pub) is None
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    # The same statement without it counts, so the field in clear alone refused it.
    whole = append(signed_fields())
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == whole["seq"]
    # A withdrawal with the field in clear withdraws nothing, though its call time is later.
    append(signed_fields(outcome="not_confirmed", when="2026-10-12T12:00:00+00:00", **{extra: FIELDS[extra]}))
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == whole["seq"]
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True


# --- --- the officer's personal fields: where they come from and where they never show. Each test below failed before its fix. ------------------------------------------


def _callback_parser() -> argparse.ArgumentParser:
    """The parser of `knight authorize callback`."""
    def inner(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
        return next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction)).choices

    return inner(inner(cli.build_parser())["authorize"])["callback"]


def _recorded() -> list[dict]:
    return [e for e in audit.read("eng-1") if e["kind"] == callback.KIND] if audit.chain_path("eng-1").exists() else []


@pytest.mark.parametrize("flag", ["--confirmed-by", "--title", "--called-by", "--number", "--published-at"])
def test_the_personal_fields_never_come_from_the_command_line(tmp_path, capsys, flag):
    # A personal field given as a flag stays in shell history, which backups keep and close never
    # reaches, and shows in process listings while the passkey is asked. Failed before: the command took each as a flag.
    options = {option for action in _callback_parser()._actions for option in action.option_strings}
    assert flag not in options
    assert {"--fields-fd", "--when", "--channel", "--outcome"} <= options
    path, key, pub = signed(tmp_path, letter())
    keyed("eng-1", scope.verify(path, pub))
    with pytest.raises(SystemExit) as exc:
        cli.main(["authorize", "callback", str(path), "--pub", str(pub), "--key", str(key), "--fields-fd", fields_fd(), flag, "Example Value",
                  "--when", FIELDS["when"], "--channel", "voice", "--outcome", "confirmed"])
    assert exc.value.code == 2 and f"unrecognized arguments: {flag} Example Value" in capsys.readouterr().err
    assert _recorded() == []


def test_the_personal_fields_are_read_from_a_file_descriptor(tmp_path, capsys):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    argv = _callback_argv(path, key, pub)
    for name in PERSONAL:
        assert not [arg for arg in argv if FIELDS[name] in arg], name
    assert cli.main(argv) == 0
    # The command no longer prints who confirmed. Failed before: the name stood on standard output.
    out, err = capsys.readouterr()
    assert "the client confirmed the signer's authority" in out
    assert FIELDS["confirmed_by"] not in out and FIELDS["confirmed_by"] not in err
    (entry,) = _recorded()
    body = records.open("eng-1").callback_detail(entry["data"])
    assert {name: body[name] for name in PERSONAL} == {name: FIELDS[name] for name in PERSONAL}
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": entry["seq"], "at": FIELDS["when"]}


def _descriptor(data: bytes, tmp_path) -> str:
    """A descriptor open for reading on a file holding `data`: the number `--fields-fd` takes."""
    held = tmp_path / f"fields-{len(data)}.json"
    held.write_bytes(data)
    return str(os.open(held, os.O_RDONLY))


@pytest.mark.parametrize(("data", "said"), [
    (json.dumps({name: FIELDS[name] for name in PERSONAL} | {"when": FIELDS["when"]}).encode(), "must hold exactly confirmed_by, title, called_by, number, published_at"),
    (json.dumps({name: FIELDS[name] for name in PERSONAL if name != "title"}).encode(), "must hold exactly confirmed_by, title, called_by, number, published_at"),
    # A list of exactly the five names has their key set, so only the check that it is an object refuses it.
    (json.dumps(list(PERSONAL)).encode(), "must hold exactly"),
    (b"Example Officer", "are not a JSON object"),
    (b"\xff\xfe", "are not a JSON object"),
    (b" " * (65536 + 1), "are longer than 65536 bytes"),
    # json keeps the last of two answers and says nothing, so the record would hold one nobody meant. Failed before: recorded.
    (json.dumps({name: FIELDS[name] for name in PERSONAL}).encode()[:-1] + b', "title": "Another"}', "write one field twice"),
], ids=["a-key-too-many", "a-key-missing", "a-list", "not-json", "not-utf-8", "too-long", "a-key-twice"])
def test_a_fields_descriptor_that_is_not_the_five_fields_is_refused(tmp_path, capsys, data, said):
    path, key, pub = signed(tmp_path, letter())
    keyed("eng-1", scope.verify(path, pub))
    argv = _callback_argv(path, key, pub)
    os.close(int(argv[argv.index("--fields-fd") + 1]))
    argv[argv.index("--fields-fd") + 1] = fd = _descriptor(data, tmp_path)
    assert cli.main(argv) == 2
    err = capsys.readouterr().err
    assert f"file descriptor {fd}" in err and said in err
    assert FIELDS["confirmed_by"] not in err
    assert _recorded() == []


class _Terminal(io.StringIO):
    """What the operator types on a terminal, one line for each question."""

    def isatty(self) -> bool:
        return True


class _EchoingTerminal(_Terminal):
    """A terminal in its usual echo mode: each line read from it is shown on the screen, here standard output and
    standard error, as scrollback and a session log keep it."""

    def readline(self, size: int | None = -1) -> str:
        line = super().readline(size)
        sys.stdout.write(line)
        sys.stderr.write(line)
        return line


def _typed(monkeypatch, answers: list[str]) -> list[str]:
    """getpass.getpass as the terminal gives it, echo off: each question is taken, answered from `answers` in turn,
    and EOFError when they run out, as getpass raises on a terminal closed early. Returns the questions asked."""
    asked: list[str] = []
    left = list(answers)

    def ask(prompt: str = "Password: ", stream=None) -> str:
        asked.append(prompt)
        if not left:
            raise EOFError
        return left.pop(0)

    monkeypatch.setattr(getpass, "getpass", ask)
    return asked


def test_the_personal_fields_are_asked_on_a_terminal(tmp_path, capsys, monkeypatch):
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    argv = _callback_argv(path, key, pub)
    at = argv.index("--fields-fd")
    os.close(int(argv[at + 1]))
    del argv[at:at + 2]
    monkeypatch.setattr(sys, "stdin", _Terminal(""))
    asked = _typed(monkeypatch, [FIELDS[name] for name in PERSONAL])
    assert cli.main(argv) == 0
    capsys.readouterr()
    assert asked[0] == "Who confirmed it (the name of the person at the client who answered): " and len(asked) == len(PERSONAL)
    (entry,) = _recorded()
    body = records.open("eng-1").callback_detail(entry["data"])
    assert {name: body[name] for name in PERSONAL} == {name: FIELDS[name] for name in PERSONAL}
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True
    # A terminal that ends before every question is answered records nothing.
    _typed(monkeypatch, [FIELDS["confirmed_by"]])
    assert cli.main(argv) == 2
    assert "the terminal closed before every personal field was given; nothing was recorded" in capsys.readouterr().err
    assert len(_recorded()) == 1


def test_the_terminal_never_echoes_the_personal_answers(tmp_path, capsys, monkeypatch):
    # The terminal read each answer with input(), which a terminal echoes, so who
    # confirmed, their title, who called and the number stood in scrollback and any session log. Each answer is now
    # read with getpass.getpass, which shows the question and turns echo off. Failed before: getpass was never asked,
    # and the echoing terminal below put every answer on standard output and standard error.
    path, key, pub = signed(tmp_path, letter())
    argv = _callback_argv(path, key, pub)
    at = argv.index("--fields-fd")
    os.close(int(argv[at + 1]))
    del argv[at:at + 2]
    monkeypatch.setattr(sys, "stdin", _EchoingTerminal("".join(f"{FIELDS[name]}\n" for name in PERSONAL)))
    asked = _typed(monkeypatch, [FIELDS[name] for name in PERSONAL])
    code = cli.main(argv)
    out, err = capsys.readouterr()
    for name in PERSONAL:
        assert FIELDS[name] not in out and FIELDS[name] not in err, name
    assert asked == [question for _, question in cli._PERSONAL_QUESTIONS]
    assert code == 0
    (entry,) = _recorded()
    body = records.open("eng-1").callback_detail(entry["data"])
    assert {name: body[name] for name in PERSONAL} == {name: FIELDS[name] for name in PERSONAL}


def test_a_terminal_that_cannot_turn_echo_off_is_refused_before_any_answer(tmp_path, capsys, monkeypatch):
    # When getpass cannot turn echo off it warns with GetPassWarning and reads the answer
    # with echo on, so the answer shows on the screen and stands in scrollback. Failed before: the warning was only
    # a warning, every answer was echoed on standard output and standard error, and the call was recorded.
    path, key, pub = signed(tmp_path, letter())
    argv = _callback_argv(path, key, pub)
    at = argv.index("--fields-fd")
    os.close(int(argv[at + 1]))
    del argv[at:at + 2]
    monkeypatch.setattr(sys, "stdin", _EchoingTerminal("".join(f"{FIELDS[name]}\n" for name in PERSONAL)))
    monkeypatch.setattr(getpass, "getpass", getpass.fallback_getpass)
    before = len(_recorded())
    code = cli.main(argv)
    out, err = capsys.readouterr()
    for name in PERSONAL:
        assert FIELDS[name] not in out and FIELDS[name] not in err, name
    assert code == 2
    assert "this terminal cannot turn echo off, so an answer would show on the screen; nothing was recorded" in err
    assert len(_recorded()) == before


def test_without_a_descriptor_or_a_terminal_the_callback_is_refused(tmp_path, capsys, monkeypatch):
    path, key, pub = signed(tmp_path, letter())
    argv = _callback_argv(path, key, pub)
    at = argv.index("--fields-fd")
    os.close(int(argv[at + 1]))
    del argv[at:at + 2]
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(FIELDS)))
    assert cli.main(argv) == 2
    assert ("never come from the command line, where shell history and process listings would keep them: give them as one JSON object "
            "on --fields-fd N, holding exactly confirmed_by, title, called_by, number, published_at, or run this command on a terminal, "
            "which asks for each") in capsys.readouterr().err
    assert _recorded() == []


def _v1(key, verified, outcome: str, when: str) -> dict:
    """A record in the format before sealing, signed with the operator's key, as Knight wrote it then: its data's fields are its statement's."""
    said = {"kind": callback.OLD_STATEMENT, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": FIELDS | {"outcome": outcome, "when": when}, "operator": "op", "time": "2026-10-12T12:01:00+00:00"}
    return audit.append("eng-1", callback.KIND, _sign_statement(key, said, said["authority_check"]))


def test_a_withdrawal_in_the_v1_format_still_withdraws(tmp_path):
    # Correctness review 1: a v1 record counted for nothing, so a v1 withdrawal stopped binding once the operator
    # recorded the earlier confirmation again in the current format. Failed before: the run below confirmed.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    _v1(key, verified, "confirmed", "2026-10-12T09:31:00+00:00")
    withdrawn = _v1(key, verified, "not_confirmed", "2026-10-12T12:00:00+00:00")
    reason = (f"the phone callback recorded at audit chain entry {withdrawn['seq']} did not confirm the signer's authority; it is in the old format, "
              "which kept the officer's details in the audit chain, and a withdrawal counts in either format")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": False, "reason": reason}
    # The operator records the 09:31 confirmation again in the current format: the later withdrawal still decides.
    record(key, pub, verified, when="2026-10-12T09:31:00+00:00")
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub)["seq"] == withdrawn["seq"]
    assert callback.standing(entries, verified, pub) == {"confirmed": False, "reason": reason}
    assert callback.old(entries, verified, pub) is None
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
    # A call made after the withdrawal, recorded in the current format, confirms; a v1 confirmation never does.
    _v1(key, verified, "confirmed", "2026-10-12T14:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    again = record(key, pub, verified, when="2026-10-12T13:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": again["seq"], "at": "2026-10-12T13:00:00+00:00"}
    # A v1 withdrawal of another letter withdraws nothing of this one; one the operator's key did not sign decides nothing.
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    said = json.loads(withdrawn["data"]["statement"]) | {"time": "2026-10-12T15:00:00+00:00"}
    for when, letter_sha, by in (("2026-10-12T16:00:00+00:00", "b" * 64, key), ("2026-10-12T16:00:00+00:00", "a" * 64, other[0])):
        fields = said["authority_check"] | {"when": when}
        audit.append("eng-1", callback.KIND, _sign_statement(by, said | {"letter_sha256": letter_sha, "authority_check": fields}, fields))
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True


@pytest.mark.parametrize("error", [records.RecordError("the store refused the object"), OSError(28, "No space left on device")], ids=["record-error", "os-error"])
def test_a_sealed_object_that_cannot_be_kept_records_nothing(tmp_path, monkeypatch, error):
    # Correctness review 2 and tests review 1: the object is kept before the entry is appended, and a store that cannot
    # keep it refuses the record. Failed before: an OSError (a full disk) escaped as a traceback.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)

    def refuse(engagement: str, data: bytes) -> str:
        raise error

    monkeypatch.setattr(records, "store_evidence", refuse)
    with pytest.raises(callback.CallbackError, match="the phone callback's personal fields could not be sealed, so nothing was recorded"):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS)
    assert _recorded() == []


def test_nothing_is_sealed_when_the_passkey_refuses(tmp_path):
    # Tests review 2: the object is kept only once the statement is signed and the passkey has answered.
    owner = SoftAuthenticator()
    path, key, pub = signed(tmp_path, letter(), owner)
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    before = sorted(p for p in paths.home().rglob("*") if p.is_file())

    def refuse(document, approvers, summary):
        raise passkey.PasskeyError("no authenticator answered")

    with pytest.raises(callback.CallbackError, match="no authenticator answered"):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS, passkey_signer=refuse)
    assert sorted(p for p in paths.home().rglob("*") if p.is_file()) == before
    assert _recorded() == []


# --- --- what already holds: each test below pins what the code already does and killed the mutant its comment
# names, which every earlier test let through. ----------------------------------------------------------------------


def test_a_v2_statement_short_of_a_clear_field_or_with_a_longer_hash_counts_for_nothing(tmp_path):
    # Killed two mutants of `_signed`: fields that are a subset of SIGNED_FIELDS accepted (the channel is the one clear
    # field the decision never reads, so only the exact set refuses its absence), and `SHA256.match` for `fullmatch`,
    # which reads 65 hexadecimal characters as a SHA-256.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    said = {"kind": callback.STATEMENT, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "operator": "op", "time": "2026-10-12T09:31:00+00:00"}

    def append(fields: dict) -> dict:
        return audit.append("eng-1", callback.KIND, _sign_statement(key, {**said, "authority_check": fields}, fields))

    for fields in ({name: value for name, value in signed_fields().items() if name != "channel"}, signed_fields(personal_sha256="c" * 65)):
        append(fields)
        assert callback.held(audit.entries("eng-1"), verified, pub) is None
    whole = append(signed_fields())
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == whole["seq"]


def test_a_statement_of_the_old_purpose_in_the_current_shape_counts_for_nothing(tmp_path):
    # Killed the mutant of `_signed` that drops the purpose check: a statement signed with the operator's key that holds
    # the current fields under the old purpose (OLD_STATEMENT) never reads as a record of the current format.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    said = {"kind": callback.OLD_STATEMENT, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": signed_fields(), "operator": "op", "time": "2026-10-12T09:31:00+00:00"}
    forged = audit.append("eng-1", callback.KIND, _sign_statement(key, said, signed_fields()))
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub) is None
    assert callback.standing(entries, verified, pub)["confirmed"] is False
    assert callback.old(entries, verified, pub)["seq"] == forged["seq"]
    # The same statement under the current purpose counts, so the purpose alone refused it.
    whole = audit.append("eng-1", callback.KIND, _sign_statement(key, {**said, "kind": callback.STATEMENT}, signed_fields()))
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": whole["seq"], "at": FIELDS["when"]}


def test_of_two_records_in_the_old_format_the_reason_names_the_later(tmp_path):
    # Killed the mutant of `_old` that keeps the first record in the old format it meets.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    _v1(key, verified, "confirmed", "2026-10-12T09:31:00+00:00")
    later = _v1(key, verified, "confirmed", "2026-10-12T09:40:00+00:00")
    entries = audit.entries("eng-1")
    assert callback.old(entries, verified, pub)["seq"] == later["seq"]
    assert callback.standing(entries, verified, pub)["reason"].startswith(f"the phone callback recorded at audit chain entry {later['seq']} is in the old format")


def test_the_sealed_details_are_refused_when_they_are_not_this_callbacks(tmp_path):
    # Killed three mutants of `records.Reader.callback_detail`: the engagement check dropped, and the EvidenceError and
    # the ValueError each left to escape unwrapped.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    first = record(key, pub, verified)
    second = record(key, pub, verified)
    reader = records.open("eng-1")

    def named(digest: str) -> dict:
        return {"fields": {**first["data"]["fields"], "personal_sha256": digest}}

    # A callback's details sealed in this engagement's store that name another engagement.
    elsewhere = records.store_evidence("eng-1", json.dumps({"engagement": "eng-2", "salt": "0" * 64, **{name: FIELDS[name] for name in PERSONAL}}, sort_keys=True).encode())
    with pytest.raises(records.RecordError, match="is not the details of a phone callback of engagement eng-1"):
        reader.callback_detail(named(elsewhere))
    # The first record's sealed object kept under the second record's name.
    card = keystore.writer_card("eng-1")
    one, two = (records.evidence_path("eng-1", card.name_key, e["data"]["fields"]["personal_sha256"]) for e in (first, second))
    two.write_bytes(one.read_bytes())
    with pytest.raises(records.RecordError, match="do not match their hash, or were not sealed for this engagement"):
        reader.callback_detail(second["data"])
    # A sealed object that is not JSON.
    with pytest.raises(records.RecordError, match="are not a JSON document"):
        reader.callback_detail(named(records.store_evidence("eng-1", b"not a JSON document")))
    assert reader.callback_detail(first["data"])["confirmed_by"] == FIELDS["confirmed_by"]


def test_the_callback_command_names_no_migrate_step_for_a_file_custody_key(tmp_path, capsys):
    # Killed the mutant of `cli._authorize_callback` that drops the check for the migrate command in the refusal, which
    # then told an operator whose key sits under file custody to record the call again once it is made.
    path, key, pub = signed(tmp_path, letter())
    keystore.create("eng-1", keystore.FileCustody(), scope={"engagement": "eng-1"})
    before = audit.chain_path("eng-1").read_bytes()
    assert cli.main(_callback_argv(path, key, pub)) == 2
    err = capsys.readouterr().err
    assert "made under file custody, which is refused for a letter mode scope" in err
    assert "then record the call again" not in err and "knight evidence migrate" not in err
    assert audit.chain_path("eng-1").read_bytes() == before


# --- --- what never confirms a callback, and what its command never prints. Each test below failed before its fix, or failed on the mutant its comment names. --


@pytest.mark.parametrize("purpose", [callback.OLD_STATEMENT, callback.STATEMENT], ids=["v1", "v2"])
def test_a_signed_withdrawal_whose_data_says_confirmed_never_confirms(tmp_path, purpose):
    # Tests review 2 (T1, high): the outcome was read from the entry's unsigned data, so only the equality guard of
    # `_old_withdrawal` and `_signed` kept a signed withdrawal, copied into an entry whose data says confirmed, from
    # confirming. Every decision now reads the signed statement. Failed before, with that guard removed: it confirmed.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    fields = (FIELDS if purpose == callback.OLD_STATEMENT else signed_fields()) | {"outcome": "not_confirmed"}
    said = {"kind": purpose, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": fields, "operator": "op", "time": "2026-10-12T12:01:00+00:00"}
    audit.append("eng-1", callback.KIND, _sign_statement(key, said, fields | {"outcome": "confirmed"}))
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub) is None
    assert callback.standing(entries, verified, pub)["confirmed"] is False
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False


@pytest.mark.parametrize("purpose", [callback.OLD_STATEMENT, callback.STATEMENT], ids=["v1", "v2"])
def test_an_entry_whose_data_names_another_summary_or_none_never_changes_the_decision(tmp_path, purpose):
    # Tests review 2 (T5): the reason read the summary hash from the entry's unsigned data, which raised KeyError on an
    # entry without one once the guard that compares it was gone. Failed before, with that guard removed: KeyError.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    ok = record(key, pub, verified)
    fields = (FIELDS if purpose == callback.OLD_STATEMENT else signed_fields()) | {"outcome": "not_confirmed", "when": "2026-10-12T12:00:00+00:00"}
    said = {"kind": purpose, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": fields, "operator": "op", "time": "2026-10-12T12:01:00+00:00"}
    data = _sign_statement(key, said, fields)
    audit.append("eng-1", callback.KIND, data | {"summary_sha256": "d" * 64})
    audit.append("eng-1", callback.KIND, {name: value for name, value in data.items() if name != "summary_sha256"})
    entries = audit.entries("eng-1")
    assert callback.held(entries, verified, pub)["seq"] == ok["seq"]
    assert callback.standing(entries, verified, pub) == {"confirmed": True, "entry": ok["seq"], "at": FIELDS["when"]}


@pytest.mark.parametrize("number", ["+1 555 0100 extension 31", 15550100123], ids=["text", "a-json-number"])
def test_a_refused_number_never_reaches_the_terminal(tmp_path, capsys, number):
    # validate once said the refused number back, and cli.main printed it on standard error. Failed
    # before: the number stood in the refusal.
    path, key, pub = signed(tmp_path, letter())
    argv = _callback_argv(path, key, pub)
    at = argv.index("--fields-fd") + 1
    os.close(int(argv[at]))
    argv[at] = _descriptor(json.dumps({name: FIELDS[name] for name in PERSONAL} | {"number": number}).encode(), tmp_path)
    assert cli.main(argv) == 2
    out, err = capsys.readouterr()
    assert "number must be 6 to 20 characters of digits" in err
    assert str(number) not in err and str(number) not in out
    assert _recorded() == []
    with pytest.raises(callback.CallbackError) as refused:
        callback.validate(FIELDS | {"number": number})
    assert str(number) not in str(refused.value)


def test_the_callback_command_never_prints_the_officer_details(tmp_path, capsys):
    # The command once printed who confirmed, which came from the descriptor or the terminal and was
    # then kept in clear wherever its output went. Failed before: the confirmer's name stood on standard output.
    path, key, pub = signed(tmp_path, letter())
    for outcome, said in (("confirmed", "confirmed"), ("not_confirmed", "did not confirm")):
        argv = _callback_argv(path, key, pub)
        argv[argv.index("--outcome") + 1] = outcome
        assert cli.main(argv) == 0
        out, err = capsys.readouterr()
        seq = _recorded()[-1]["seq"]
        assert f"recorded the phone callback for eng-1 at audit chain entry {seq}, signed with the key file: the client {said} the signer's authority" in out
        for name in PERSONAL:
            assert FIELDS[name] not in out and FIELDS[name] not in err, name


@pytest.mark.parametrize("fd", ["-1", str(10 ** 20), "closed"])
def test_a_fields_descriptor_that_cannot_be_read_is_refused(tmp_path, capsys, fd):
    # Correctness review 2 (C2) and tests review 2 (T9): a negative or huge --fields-fd escaped as a traceback with
    # exit 1, and the refusal of a closed one was unpinned. Failed before: ValueError and OverflowError escaped.
    path, key, pub = signed(tmp_path, letter())
    argv = _callback_argv(path, key, pub)
    at = argv.index("--fields-fd") + 1
    os.close(int(argv[at]))
    if fd != "closed":
        argv[at] = fd
    if fd == "-1":
        with pytest.raises(SystemExit) as exc:
            cli.main(argv)
        assert exc.value.code == 2
        assert "argument --fields-fd: a file descriptor is a number of 0 or more" in capsys.readouterr().err
    else:
        assert cli.main(argv) == 2
        assert f"cannot read the personal fields from file descriptor {argv[at]}" in capsys.readouterr().err
    assert _recorded() == []
    if fd != "closed":
        with pytest.raises(callback.CallbackError, match=f"cannot read the personal fields from file descriptor {fd}"):
            cli._personal_fields(int(fd))


def test_a_later_confirmation_in_the_old_format_is_named_beside_the_withdrawal_that_decides(tmp_path):
    # Correctness review 2 (C3): a v1 withdrawal at 12:00 then a v1 confirmation at 13:00, and the reason named only the
    # withdrawal, so the operator saw no reason the later call did not count. Failed before: the reason stopped there.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    withdrawn = _v1(key, verified, "not_confirmed", "2026-10-12T12:00:00+00:00")
    later = _v1(key, verified, "confirmed", "2026-10-12T13:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": False, "reason": (
        f"the phone callback recorded at audit chain entry {withdrawn['seq']} did not confirm the signer's authority; it is in the old format, "
        "which kept the officer's details in the audit chain, and a withdrawal counts in either format; the phone callback recorded at audit "
        f"chain entry {later['seq']} confirmed it for a later call time (2026-10-12T13:00:00+00:00), but it is in the old format and counts for "
        "nothing, so record that call again with knight authorize callback")}
    # Recorded again in the current format, the later call decides.
    again = record(key, pub, verified, when="2026-10-12T13:00:00+00:00")
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": again["seq"], "at": "2026-10-12T13:00:00+00:00"}


# --- --- more of what already holds: each pins what the code does and kills the mutant its comment names. -------------


def test_a_v1_withdrawal_for_another_letter_is_never_named_as_a_record_for_another_summary(tmp_path):
    # Kills counting a withdrawal in the old format as signed for the engagement at all (_newest's newest_any): the
    # reason then named it as a record for another summary, which asks for nothing the operator can do.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    first = _v1(key, verified, "confirmed", "2026-10-12T09:31:00+00:00")
    said = json.loads(first["data"]["statement"]) | {"letter_sha256": "b" * 64}
    fields = said["authority_check"] | {"outcome": "not_confirmed", "when": "2026-10-12T10:00:00+00:00"}
    other = audit.append("eng-1", callback.KIND, _sign_statement(key, said | {"authority_check": fields}, fields))
    state = callback.standing(audit.entries("eng-1"), verified, pub)
    assert state["confirmed"] is False
    assert state["reason"].startswith(f"the phone callback recorded at audit chain entry {other['seq']} is in the old format"), state
    assert "another summary" not in state["reason"]


def _v1_withdrawal(verified, **more) -> dict:
    """The statement of a withdrawal in the format before sealing, as Knight wrote it then, with `more` on top."""
    return {"kind": callback.OLD_STATEMENT, "engagement": "eng-1", "summary_sha256": authorize.summary_sha256(verified), "letter_sha256": "a" * 64,
            "authority_check": FIELDS | {"outcome": "not_confirmed", "when": "2026-10-12T12:00:00+00:00"}, "operator": "op",
            "time": "2026-10-12T12:01:00+00:00"} | more


def test_a_v1_withdrawal_holding_a_key_knight_never_wrote_withdraws_nothing(tmp_path):
    # Kills dropping the exact key set of _old_withdrawal: the withdrawal below then decided.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    ok = record(key, pub, verified)
    said = _v1_withdrawal(verified, extra="x")
    audit.append("eng-1", callback.KIND, _sign_statement(key, said, said["authority_check"]))
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == ok["seq"]
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True


@pytest.mark.parametrize("purpose", [callback.OLD_STATEMENT, callback.STATEMENT], ids=["v1", "v2"])
def test_a_withdrawal_signed_for_another_engagement_withdraws_nothing(tmp_path, purpose):
    # Kills dropping the statement's engagement from _said: a withdrawal the operator signed for eng-2, appended to
    # this engagement's chain, then withdrew this engagement's confirmation.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    ok = record(key, pub, verified)
    base = _v1_withdrawal(verified) if purpose == callback.OLD_STATEMENT else json.loads(ok["data"]["statement"])
    fields = base["authority_check"] | {"outcome": "not_confirmed", "when": "2026-10-12T12:00:00+00:00"}
    audit.append("eng-1", callback.KIND, _sign_statement(key, base | {"engagement": "eng-2", "authority_check": fields}, fields))
    assert callback.held(audit.entries("eng-1"), verified, pub)["seq"] == ok["seq"]
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is True


def test_a_v1_statement_under_another_entry_kind_is_not_an_old_record(tmp_path):
    # Kills dropping the entry kind from _old: a statement in the old format the operator's key signed, chained under
    # another kind, was then named as a phone callback in the old format.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    said = _v1_withdrawal(verified, authority_check=FIELDS)
    audit.append("eng-1", audit.ACKNOWLEDGED, _sign_statement(key, said, said["authority_check"]))
    entries = audit.entries("eng-1")
    assert callback.old(entries, verified, pub) is None and callback.held(entries, verified, pub) is None
    assert callback.standing(entries, verified, pub)["reason"].startswith("the audit chain holds no phone callback record for this scope's summary")


def test_the_fields_descriptor_is_closed_once_read(tmp_path, capsys):
    # Kills os.fdopen(fd, closefd=False): the descriptor the operator handed over stayed open after the command.
    path, key, pub = signed(tmp_path, letter())
    argv = _callback_argv(path, key, pub)
    fd = int(argv[argv.index("--fields-fd") + 1])
    held = os.fstat(fd)
    assert cli.main(argv) == 0
    capsys.readouterr()
    try:
        after = os.fstat(fd)
    except OSError:
        return
    # The number was taken again by something opened since; it is no longer the operator's file.
    assert (after.st_dev, after.st_ino) != (held.st_dev, held.st_ino)


def test_sealed_details_that_are_not_a_callbacks_object_are_refused(tmp_path):
    # Kills dropping the isinstance check of records.callback_detail, and holding its key set only to a subset: a
    # list of the names, a number, or the details with a key more were each returned as the details.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    first = record(key, pub, verified)
    reader = records.open("eng-1")
    body = reader.callback_detail(first["data"])
    for doc in (["engagement", "salt", *PERSONAL], 5, body | {"extra": "x"}):
        digest = records.store_evidence("eng-1", json.dumps(doc, sort_keys=True).encode())
        with pytest.raises(records.RecordError, match="is not the details of a phone callback"):
            reader.callback_detail({"fields": {**first["data"]["fields"], "personal_sha256": digest}})


def test_a_callback_record_that_a_closed_marker_alone_lands_inside_is_refused_and_adds_no_entry(tmp_path, monkeypatch, idle_daemons):
    # A5: audit.not_closed refuses on the closed marker as well as on the chain's engagement_closed entry. The marker
    # alone, with no such entry in the chain, landing between the record's seal and its append: the record is refused
    # in the marker's words and the chain is left byte for byte as it was. A marker there from the start is refused
    # earlier, by the keystore, so only one that lands inside reaches this check. The sealed fields written before the
    # marker stay, unreadable, as record's own words say. Failed first with the check taken out of the append.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    marker = audit.closed_path("eng-1")
    real, held = records.store_evidence, []

    def sealed_then_marked(engagement, data):
        digest = real(engagement, data)
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("")
        held.append(audit.read_text("eng-1"))
        return digest

    monkeypatch.setattr(records, "store_evidence", sealed_then_marked)
    with pytest.raises(audit.AuditError) as refused:
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS)
    assert str(refused.value) == (f"engagement eng-1 is closed ({marker}): it takes no call, no claim and no new key, "
                                  "whatever its audit chain holds; reopening it needs a new engagement id")
    assert held and audit.read_text("eng-1") == held[0]
    assert audit.closed_entry(audit.read("eng-1")) is None and callback.KIND not in [e["kind"] for e in audit.read("eng-1")]


def test_a_callback_record_that_a_close_lands_inside_is_refused_and_writes_nothing_after_it(tmp_path, monkeypatch, idle_daemons):
    # Failed before: a whole close landing between the record's seal and its append left
    # the chain ending engagement_closed, then authority_check, naming sealed fields close had removed, and the chain
    # still verified. The append now takes audit.not_closed, as a call's does.
    from knight import close

    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    audit.halt("eng-1", "the test is over", "operator")
    real, shut = records.store_evidence, []

    def sealed_then_closed(engagement, data):
        digest = real(engagement, data)
        shut.append(close.close("eng-1", verified["operator"], key, pub, verified_scope=verified).entry)
        return digest

    monkeypatch.setattr(records, "store_evidence", sealed_then_closed)
    with pytest.raises(audit.AuditError, match="^engagement eng-1 was closed at audit chain entry"):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS)
    entries = audit.read("eng-1")
    assert shut and entries[-1]["kind"] == audit.CLOSED and entries[-1]["seq"] == shut[0]["seq"]


# --- The record is signed by the operator's signer pair (conditions 2 and 5) ---------------
# record signs its statement as a format 2 document of kind "callback", checks both halves against the public key file
# before a passkey is asked, and appends with append_signed, so the chain's signer_pair entry lands just ahead of the
# first record. The readers decide by place: a record before the signer_pair entry is history, checked as Ed25519 hex;
# from it on, only the pair's document counts.


def test_a_record_on_a_fresh_chain_carries_the_signer_pair_entry_and_stores_the_document(tmp_path):
    # Failing before W2: record signed with Ed25519 alone, stored 128 hex digits and wrote no signer_pair entry.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    before = len(audit.entries("eng-1"))
    entry = callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS)
    entries = audit.entries("eng-1")
    assert [e["kind"] for e in entries[before:]] == [audit.SIGNER_PAIR, callback.KIND]
    # The lead says history false, so nothing before it is read as Ed25519 history.
    assert json.loads(entries[entry["seq"] - 1]["data"]["statement"])["history"] is False
    pair = scope.public_pair(pub)
    assert audit.pair_place(entries, pair, "eng-1") == 0
    document = entry["data"]["signature"]
    assert isinstance(document, dict) and document["format"] == 2
    signer.verify("callback", entry["data"]["statement"].encode(), document, pair)
    # The key file's signer digest is over the document the entry holds.
    assert entry["data"]["signer"] == {"kind": passkey.PAIR, "signature_sha256": passkey.digest_json({"pair": document})}
    # A second record writes no second signer_pair entry.
    again = record(key, pub, verified, when="2026-10-12T10:00:00+00:00")
    assert [e["kind"] for e in audit.entries("eng-1")[entry["seq"] + 1:]] == [callback.KIND] and again["seq"] == entry["seq"] + 1


@pytest.mark.parametrize("forged", ["a key file whose ML-DSA half is another pair's", "a document with its ML-DSA half stripped"])
def test_a_record_whose_ml_dsa_half_does_not_hold_is_refused_before_the_passkey_is_asked(tmp_path, monkeypatch, forged):
    # Failing before W2: record signed and checked the Ed25519 half alone, so a key file holding the operator's Ed25519
    # key beside another module lattice digital signature algorithm (ML-DSA) key, or a signature with no ML-DSA half,
    # recorded the callback, and the passkey was asked. Condition 5: the pair check runs first and refuses, and passkey.check_document is never reached.
    owner = SoftAuthenticator()
    path, key, pub = signed(tmp_path, letter(), owner)
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    if forged.startswith("a key file"):
        key = pairfix.write_twin_key(key, tmp_path / "twin.key")
    else:
        real = signer.sign

        def stripped(kind, data, pair):
            document = real(kind, data, pair)
            del document[signer.MLDSA65]
            return document

        monkeypatch.setattr(signer, "sign", stripped)
    asked, checked = [], []
    check = passkey.check_document
    monkeypatch.setattr(passkey, "check_document", lambda *a, **k: checked.append(a) or check(*a, **k))

    def sign(document, approvers, summary):
        asked.append(summary)
        return owner.assertion(document)

    before = audit.chain_path("eng-1").read_bytes()
    with pytest.raises(callback.CallbackError, match="^the private key does not match the operator's public key$"):
        callback.record("eng-1", "op", key, pub, verified_scope=verified, fields=FIELDS, passkey_signer=sign)
    assert asked == [] and checked == []
    assert audit.chain_path("eng-1").read_bytes() == before


def test_a_record_signed_before_the_pair_still_counts_by_its_place(tmp_path):
    # Failing before W2: the pair wrote no signer_pair entry, so nothing marked where the Ed25519 history ends. What
    # this test also keeps: a confirmation stored as Ed25519 hex before the entry knight scope keygen --upgrade writes,
    # which says history true, still decides once the pair signs. With no such entry it counts for nothing.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    keyed("eng-1", verified)
    old = audit.append("eng-1", callback.KIND, forge(verified, lambda statement: pairfix.ed25519_hex(statement, key)))
    assert callback.standing(audit.entries("eng-1"), verified, pub)["confirmed"] is False
    marker = pairfix.place("eng-1", key, pub, history=True)
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": old["seq"], "at": FIELDS["when"]}
    # The pair records a withdrawal of an earlier call: the history confirmation, with the later call time, decides.
    withdrawn = record(key, pub, verified, outcome="not_confirmed", when="2026-10-12T08:00:00+00:00")
    entries = audit.entries("eng-1")
    assert [e["kind"] for e in entries].count(audit.SIGNER_PAIR) == 1
    assert old["seq"] < audit.pair_place(entries, scope.public_pair(pub), "eng-1") == marker["seq"] < withdrawn["seq"]
    assert callback.held(entries, verified, pub)["seq"] == old["seq"]
    assert callback.standing(entries, verified, pub) == {"confirmed": True, "entry": old["seq"], "at": FIELDS["when"]}


FORGED_AFTER = {
    "Ed25519 hex": lambda statement, key: pairfix.ed25519_hex(statement, key),
    "the ML-DSA half stripped": lambda statement, key: pairfix.stripped("callback", statement, key),
    "the ML-DSA half of another pair": lambda statement, key: pairfix.twin_signed("callback", statement, key),
    "the pair's document for another kind": lambda statement, key: pairfix.pair_signed("acknowledge", statement, key),
}


@pytest.mark.parametrize("forged", FORGED_AFTER.values(), ids=FORGED_AFTER.keys())
def test_after_the_signer_pair_entry_only_the_pairs_document_counts(tmp_path, forged):
    # Failing before W2: every record was read as Ed25519 hex, so the hex confirmation below outran the withdrawal and
    # the pair's own document read as unsigned. Condition 2: the place decides, never the stored value's form.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    withdrawn = record(key, pub, verified, outcome="not_confirmed", when="2026-10-12T08:00:00+00:00")
    data = forge(verified, lambda statement: forged(statement, key))
    audit.append("eng-1", callback.KIND, data)
    entries = audit.entries("eng-1")
    # The signer_pair entry just ahead of the withdrawal says history false, so no history ends there.
    assert entries[withdrawn["seq"] - 1]["kind"] == audit.SIGNER_PAIR
    assert audit.pair_place(entries, scope.public_pair(pub), "eng-1") == 0
    assert callback.held(entries, verified, pub)["seq"] == withdrawn["seq"]
    assert callback.standing(entries, verified, pub)["confirmed"] is False
    # The same statement with the pair's own document confirms, so the signature alone kept it out.
    good = audit.append("eng-1", callback.KIND, dict(data, signature=pairfix.pair_signed("callback", data["statement"].encode(), key)))
    assert callback.standing(audit.entries("eng-1"), verified, pub) == {"confirmed": True, "entry": good["seq"], "at": FIELDS["when"]}


def test_a_signer_pair_entry_another_pair_signed_counts_no_record_and_says_why(tmp_path):
    # Failing before W2: the reader knew no signer_pair entry, so a planted one changed nothing and the history
    # confirmation before it still confirmed. A marker that does not hold refuses every record, history too, and
    # standing says so rather than raising.
    path, key, pub = signed(tmp_path, letter())
    verified = scope.verify(path, pub)
    old = audit.append("eng-1", callback.KIND, forge(verified, lambda statement: pairfix.ed25519_hex(statement, key)))
    other = (tmp_path / "other.key", tmp_path / "other.pub")
    scope.generate_key(*other)
    planted = pairfix.place("eng-1", *other)
    entries = audit.entries("eng-1")
    assert planted["seq"] > old["seq"]
    assert callback.held(entries, verified, pub) is None and callback.old(entries, verified, pub) is None
    state = callback.standing(entries, verified, pub)
    assert state["confirmed"] is False and f"the signer_pair entry {planted['seq']} does not verify for the operator's pair" in state["reason"]
    assert World().prover(public_key=pub).attach(verified, "app.example.test")["authorization"]["authority_check"]["confirmed"] is False
