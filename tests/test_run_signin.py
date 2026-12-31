"""The run loop's account route: a sign-in call hands a lab test account's sealed password to the sign-in tool.

The signed scope lists the account, accounts.add seals `<user name>:<password>` for it, and the
call names it in its top-level `account` alone. The harness fills the profile's account slots from the scope's entry,
opens the password once the gate has allowed the call and its argument vector is built, and the container backend
writes it as the tool's one standard input frame after the call's start entry is in the chain. The password is never
spent. The tool runs on tests/fakebackend.py, and once as a real `signin.py --signin` process. Every password and
session is a canary of the form lab-canary- and 16 random hexadecimal digits. Each test here failed before the fix:
the token route refused the sign-in profile (run.STDIN_OUTSIDE_TABLE) and signin_v1 was not registered.
"""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import re
import random
import secrets
import subprocess
import sys
import time
import urllib.parse
from types import SimpleNamespace

import pytest
import yaml
from opabin import needs_opa

import childenv
import dockerinfo
import fakebackend
import sealed
from knight import accounts, approval, audit, broker, container, daemons, estimate, failure, joust, lab, parse, parsers, profile, records, run, scope, tools
from knight.verify import web
from test_signin import NONCE, SCRIPT, WORD_RUNS, Account, Lab, argv, word_run
from test_run import _keep_a_lab_authority, _token_places, _tools, _zeroed, home  # noqa: F401 (home is a fixture)
from test_scope import ACCOUNT_SIGNIN as BARE_SIGNIN, ADMIN, CUSTOMER as BARE_CUSTOMER, accounts_doc

# The lab shop signs in over http, which its scope writes, so these tests' step names http. A step
# that names no scheme signs in over https (BARE_SIGNIN), which the scheme tests below take.
ACCOUNT_SIGNIN = dict(BARE_SIGNIN, scheme="http")
CUSTOMER = dict(BARE_CUSTOMER, signin=ACCOUNT_SIGNIN)

ENGAGEMENT = "lab-001"
USER = b"customer@example.test"
SIGNIN = {"engagement": ENGAGEMENT, "run_id": "s1", "lane": "web", "tool": "signin", "profile": "account",
          "target": "juice-shop.lab.test", "account": "customer", "inputs": {"scheme": "http", "port": 3000}}
# What the profile's command line is once the harness filled the account slots from CUSTOMER's sign-in step.
SIGNIN_ARGV = ["signin", "--signin", "--address", "172.18.0.2", "--host-header", "juice-shop.lab.test:3000", "--target",
               "juice-shop.lab.test", "--scheme", "http", "--port", "3000", "--kind", "json", "--path", "/rest/user/login",
               "--username-field", "email", "--password-field", "password", "--session-kind", "bearer", "--session-name",
               "token", "--check-path", "/rest/user/whoami", "--session-send", "header"]
CHECK_BODY = b'{"user":{"id":1}}'
# The nonce the stand-in tool's line ends with: the real tool makes a new one each run.
LINE_NONCE = hashlib.sha256(b"stand-in nonce").hexdigest()
# The gate's own ask, taken before any fixture stands in for it.
REAL_ASK = run.gate.ask


def canary() -> bytes:
    return b"lab-canary-" + secrets.token_hex(8).encode("ascii")


def forms(secret: bytes) -> list[bytes]:
    """`secret` as a writer could leak it: raw, percent-encoded, and base64 in both alphabets, padded and not."""
    return [secret, urllib.parse.quote_from_bytes(secret, safe="").encode("ascii"), base64.b64encode(secret),
            base64.urlsafe_b64encode(secret), base64.b64encode(secret).rstrip(b"=")]


def frame(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def signin_line(session: bytes, error: str | None = None) -> bytes:
    """The one line the sign-in tool prints for a session that signed in and a check that read CHECK_BODY."""
    return json.dumps({"signin_status": 200, "check_status": 200, "session_sha256": hashlib.sha256(session).hexdigest(),
                       "check_body_sha256": hashlib.sha256(CHECK_BODY).hexdigest(), "check_body_bytes": len(CHECK_BODY),
                       "error": error, "nonce": LINE_NONCE}).encode() + b"\n"


def signed_scope(tmp_path, *entries, name="signin", access=()):
    """The example scope with these accounts, signed with a throwaway key: the verified scope and its public key. With
    `access`, the scope is gray_box and lists those access_control items, the objects a swap may read."""
    path = tmp_path / f"{name}.yaml"
    doc = accounts_doc(*entries)
    if access:
        doc["scope"]["knowledge"] = {"level": "gray_box"}
        doc["scope"]["access_control"] = [dict(i) for i in access]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / f"{name}.key", tmp_path / f"{name}.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), public


@pytest.fixture
def world(tmp_path, home, monkeypatch):  # noqa: F811 (the fixture test_run defines)
    """The customer and admin accounts signed, the customer's `<user name>:<password>` sealed, the gate allowing, the
    stand-in backend answering with the tool's line, and spies on what the harness opens, feeds, zeroes and stores."""
    return make_world(tmp_path, monkeypatch)


def make_world(tmp_path, monkeypatch):
    """The `world` fixture's body, for a test home already in place: tests/test_run.py REFUSAL_ARMS reaches the sign-in
    error word's exit through it."""
    signed, public = signed_scope(tmp_path, CUSTOMER, ADMIN)
    password, session = canary(), canary()
    secret = USER + b":" + password
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), signed)
    w = SimpleNamespace(signed=signed, public=public, password=password, session=session, secret=secret, key_id=key_id,
                        events=[], opened=[], fed=[], zeroed=[], stored=[])

    def ask(call, s, **k):
        w.events.append("gate")
        return run.gate.Decision(True, [])

    monkeypatch.setattr(run.gate, "ask", ask)
    w.fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2"}))
    w.fake.answers["signin.account"] = lambda r: signin_line(session)
    real_resolve, real_feed, real_zero, real_store = accounts.resolve, container.key_feed, run.zero_token, run.store_evidence

    def resolve(*a, **k):
        got = real_resolve(*a, **k)
        w.events.append("resolve")
        w.opened.append(got)
        return got

    def key_feed(credential):
        feed = real_feed(credential)

        def fed(pipe, ended):
            # The chain's last entry at the moment the frame is written to the tool's standard input.
            last = audit.read(ENGAGEMENT)[-1]
            w.events.append("frame")
            w.fed.append((last["kind"], last["seq"], bytes(credential.key) == secret))
            feed(pipe, ended)

        return fed

    def zero(buffer):
        w.zeroed.append(buffer)
        real_zero(buffer)

    def stored(engagement, data):
        w.stored.append(bytes(data))
        return real_store(engagement, data)

    monkeypatch.setattr(accounts, "resolve", resolve)
    monkeypatch.setattr(container, "key_feed", key_feed)
    monkeypatch.setattr(run, "zero_token", zero)
    monkeypatch.setattr(run, "store_evidence", stored)
    w.call = lambda **change: {k: v for k, v in dict(copy.deepcopy(SIGNIN), **change).items() if v is not None}
    w.run = lambda call=None, **kw: run.execute(call if call is not None else w.call(), w.signed, w.public, **kw)
    return w


def _entry(result):
    (entry,) = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"]["record"] == result.record.name]
    return entry


def _key_entries():
    return [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == accounts.TOOL_KEY_ENTRY]


def _never(what):
    def stub(*a, **k):
        raise AssertionError(f"{what} ran")
    return stub


# --- Rule 1: an account route beside the token table, and a password that is never spent ------------------------------


def test_a_signin_call_is_done_and_its_tool_reads_the_sealed_frame(world):
    result = world.run()
    assert result.status == "done", (result.reasons, result.detail)
    (tool,) = [r for r in _tools(world.fake) if r.tool_box is not None]
    assert tool.key_stdin == frame(world.secret)
    assert len(world.opened) == 1 and world.opened[0].key_id == world.key_id


def test_the_password_is_reusable_no_call_spends_it_or_removes_its_file(world):
    before = _key_entries()
    source = accounts.sealed_source(ENGAGEMENT, "customer", world.signed)
    for run_id in ("s1", "s2"):
        result = world.run(world.call(run_id=run_id))
        assert result.status == "done", (result.reasons, result.detail)
    # No tool_key entry was written and the file still opens under the key id the chain names.
    assert _key_entries() == before
    assert records.open_tool_key(ENGAGEMENT, source) == (world.key_id, bytearray(world.secret))
    assert [t.key_stdin for t in _tools(world.fake) if t.tool_box is not None] == [frame(world.secret)] * 2


# --- Rule 2: the password is opened after the gate, and its frame reaches the tool after the start entry --------------


def test_the_frame_reaches_the_tool_only_after_the_calls_start_entry_is_in_the_chain(world):
    result = world.run()
    assert result.status == "done", (result.reasons, result.detail)
    start = sealed.body(result.record)["start_entry"]
    # At the moment the frame was written, the chain's last entry was this call's own start, and the key was whole.
    assert world.fed == [(audit.CALL_STARTED, start, True)]
    assert type(start) is int and _entry(result)["start_entry"] == start
    # Every gate answer (the call's, and the one for the address the lookup found) came before the password was opened,
    # and the frame came after the open.
    gates = world.events[:-2]
    assert gates and set(gates) == {"gate"} and world.events[-2:] == ["resolve", "frame"]


# --- Rule 3: the account comes from the call's top-level `account` alone ---------------------------------------------

ELSEWHERE = {
    "inputs account": lambda c: c["inputs"].update(account="customer"),
    "account_ref input": lambda c: c["inputs"].update(account_ref="customer"),
    "as_account_ref input": lambda c: c["inputs"].update(as_account_ref="customer"),
    "Account": lambda c: c.update(Account="customer"),
    "accounts": lambda c: c.update(accounts=["customer"]),
    "account_id": lambda c: c.update(account_id="customer"),
    "acct": lambda c: c.update(acct="customer"),
}


@pytest.mark.parametrize("spelling", list(ELSEWHERE))
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_call_that_names_its_account_any_other_way_is_refused_before_the_gate(world, monkeypatch, spelling, dry_run):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    call = world.call()
    ELSEWHERE[spelling](call)
    result = world.run(call, dry_run=dry_run)
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_ELSEWHERE])
    assert "customer" not in run.ACCOUNT_ELSEWHERE and world.opened == [] and _tools(world.fake) == []


def test_the_other_spellings_are_refused_for_a_call_to_another_tool_too(world, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    call = {"engagement": ENGAGEMENT, "run_id": "z1", "lane": "web", "tool": "zap", "profile": "baseline",
            "target": "juice-shop.lab.test", "acct": "customer",
            "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
    result = world.run(call)
    assert (result.status, result.reasons) == ("refused", [run.ACCOUNT_ELSEWHERE])


# --- Rule 4: the sign-in profile requires an account -----------------------------------------------------------------


@pytest.mark.parametrize("given", [None, "", 7, ["customer"]])
def test_a_signin_call_with_no_top_level_account_is_refused_before_the_gate(world, monkeypatch, given):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = world.run(world.call(account=given))
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.NO_ACCOUNT])
    assert world.opened == [] and _tools(world.fake) == []


# --- Rule 5: the account slots come from the signed scope's entry, never from the call --------------------------------


def test_the_account_slots_are_filled_from_the_scope_entry_the_call_names(world):
    result = world.run()
    assert result.status == "done", (result.reasons, result.detail)
    (tool,) = [r for r in _tools(world.fake) if r.tool_box is not None]
    assert tool.argv == SIGNIN_ARGV == result.argv


def test_another_scope_entry_gives_other_slots(world, tmp_path):
    form = dict(CUSTOMER, target="Juice-Shop.lab.test.", signin={"kind": "form", "path": "/login", "username_field": "user",
                                                                "password_field": "pass", "session": {"kind": "cookie", "name": "sid"},
                                                                "check_path": "/me", "port": 3000, "scheme": "http"})
    signed, public = signed_scope(tmp_path, form, name="form")
    result = run.execute(world.call(), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    flags = dict(zip(result.argv[2::2], result.argv[3::2], strict=True))
    assert {k: flags[k] for k in ("--host-header", "--kind", "--path", "--username-field", "--password-field",
                                  "--session-kind", "--session-name", "--check-path")} == {
        "--host-header": "juice-shop.lab.test:3000", "--kind": "form", "--path": "/login", "--username-field": "user",
        "--password-field": "pass", "--session-kind": "cookie", "--session-name": "sid", "--check-path": "/me"}


def test_slot_values_the_call_gives_never_reach_the_command_line(world):
    # A slot named as an input is no input of the profile; a top-level key of the same name or a sign-in step of the
    # call's own is passed over, and the slots still come from the scope.
    given = world.call()
    given["inputs"]["account.path"] = "/evil"
    refused = world.run(given)
    assert refused.status == "refused" and world.opened == []
    planted = world.call(**{"account.path": "/evil", "signin": {"path": "/evil", "kind": "form"}, "host_header": "evil.test"})
    result = world.run(planted)
    assert result.status == "done", (result.reasons, result.detail)
    assert result.argv == SIGNIN_ARGV and not any("evil" in arg for arg in result.argv)


def test_an_account_with_no_signin_step_is_refused_before_the_gate(world, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = world.run(world.call(account="admin"))
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.NO_SIGNIN_STEP])
    assert world.opened == []


def test_an_account_the_scope_does_not_list_is_refused_before_the_gate(world, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = world.run(world.call(account="ghost"))
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_UNLISTED])
    assert "ghost" not in run.ACCOUNT_UNLISTED and world.opened == []


# --- Rule 6: the chain entry carries the account and the key id, and the sealed record alone the session's hash -------


# A password's form, its handle and the account it belongs to: a session can be a function of the password, so its
# hash is kept in the sealed run record alone and never in the plaintext chain. Failed before: the entry held it.
def test_the_call_entry_carries_the_account_and_the_key_id_and_the_record_alone_the_session_hash(world):
    result = world.run()
    assert result.status == "done", (result.reasons, result.detail)
    entry = _entry(result)
    assert (entry["account"], entry["credential_key_id"]) == ("customer", world.key_id)
    # A two-account read's entry names its owner and the owner's key id too; a sign-in call names neither.
    assert run.ACCOUNT_ENTRY == ("account", "credential_key_id", "owner_account", "owner_credential_key_id", "sign_ins")
    assert entry["sign_ins"] == {world.key_id: accounts.IN}
    assert "owner_account" not in entry and "owner_credential_key_id" not in entry
    digest = hashlib.sha256(world.session).hexdigest()
    assert "session_sha256" not in entry and "check_body_sha256" not in entry
    assert digest not in audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    body = sealed.body(result.record)
    assert body["signins"][0]["session_sha256"] == digest
    assert body["signins"] == [{"target": "juice-shop.lab.test", **parse.signin_v1(signin_line(world.session))[0]}]
    assert body["call"]["account"] == "customer"
    assert result.signins == body["signins"]


# The chain holds the plaintext SHA-256 of a sign-in's evidence, the tool's line, and of its run record, and with a
# line of statuses and hashes alone a chain holder could test guesses at a session against either. Two sign-ins of
# the real tool against identical replies, each fed to the run loop, now give two evidence hashes and two record
# hashes, since each line carries a nonce of its own; the sealed record's signins row keeps the nonce, and the chain
# holds no byte of it. Failed before: the tool printed no nonce, so the two lines, and their evidence hashes in the
# chain, were the same.
def test_two_identical_signins_give_different_evidence_and_record_hashes_in_the_chain(world, tmp_path):
    acct = Account()
    results, outputs = [], []
    for run_id in ("s1", "s2"):
        with Lab(acct.replies()) as server:
            proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *argv(server.port)], input=acct.stdin(),
                                  capture_output=True, timeout=90, check=False, env=childenv.child_env(tmp_path / "child"))
        world.fake.answers["signin.account"] = lambda r, proc=proc: (proc.returncode, proc.stdout, proc.stderr)
        result = world.run(world.call(run_id=run_id))
        assert result.status == "done", (result.reasons, result.detail)
        results.append(result)
        outputs.append(proc.stdout)
    first, second = (_entry(result) for result in results)
    assert first["evidence_sha256"] != second["evidence_sha256"]
    assert first["record_sha256"] != second["record_sha256"]
    nonces = [json.loads(out)["nonce"] for out in outputs]
    assert nonces[0] != nonces[1] and all(NONCE.fullmatch(n) for n in nonces)
    for result, out, nonce in zip(results, outputs, nonces, strict=True):
        # The run record's signins row is the parser's record whole, its nonce included.
        row = sealed.body(result.record)["signins"]
        assert row == [{"target": "juice-shop.lab.test", **parse.signin_v1(out)[0]}] and row[0]["nonce"] == nonce
    chain = audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    assert not [n for n in nonces if n in chain]


def test_a_call_with_no_account_carries_none_of_the_three_keys(world, monkeypatch):
    # A refused sign-in with no account, and a sign-in the gate refused before any password was opened.
    first = world.run(world.call(account=None))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(False, ["stand-in refusal"]))
    second = world.run()
    assert (first.status, second.status) == ("refused", "refused")
    assert not {"account", "credential_key_id", "session_sha256"} & set(_entry(first))
    # The gate's refusal names the account, as the call did, and holds no key id or session.
    assert _entry(second)["account"] == "customer"
    assert not {"credential_key_id", "session_sha256"} & set(_entry(second))


# --- Rule 7: the output is searched for the password and withheld on a hit -------------------------------------------


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_output_that_holds_the_password_is_withheld(world, stream):
    leak = signin_line(world.session) + world.password + b"\n"
    world.fake.answers["signin.account"] = lambda r: (0, leak, b"") if stream == "stdout" else (0, signin_line(world.session), b"x" + world.password)
    result = world.run()
    # A password in the output is refused in its own words, never the token's.
    assert (result.status, result.reasons) == ("failed", [run.PASSWORD_IN_OUTPUT])
    assert "password" in run.PASSWORD_IN_OUTPUT and "token" not in run.PASSWORD_IN_OUTPUT
    assert world.stored == [] and result.evidence_sha256 is None
    assert all(form not in sealed.text(result.record).encode() for form in forms(world.password))


def test_a_cut_output_that_ends_in_the_passwords_first_bytes_is_withheld_in_the_passwords_words(world):
    # A non-zero exit cuts the stream (run.token_cut), so a stream ending in the password's first bytes is a tail hit.
    world.fake.answers["signin.account"] = lambda r: (1, signin_line(world.session) + world.password[:6], b"")
    result = world.run()
    assert result.status == "failed" and result.reasons[-1] == run.PASSWORD_TAIL_IN_OUTPUT, result.reasons
    assert run.KEY_TAIL_IN_OUTPUT not in result.reasons and run.KEY_IN_OUTPUT not in result.reasons
    assert "password" in run.PASSWORD_TAIL_IN_OUTPUT and "token" not in run.PASSWORD_TAIL_IN_OUTPUT
    assert world.stored == [] and result.evidence_sha256 is None


# --- Rule 8: the parser ------------------------------------------------------------------------------------------------


def test_signin_v1_is_registered_with_its_family_and_routed_record_field():
    entry = parsers.REGISTRY["signin_v1"]
    assert (entry.kind, entry.function, entry.record_field, entry.family) == ("tool", parse.signin_v1, "signins", "signin")
    assert "signins" in run.ROUTED_FIELDS and "signins" not in run.REFUSED_FIELDS
    assert profile.load("web", "signin", catalog_profile="account").data["parser"] == "signin_v1"


# --- Rule 9: no proxy ---------------------------------------------------------------------------------------------------


def test_a_signin_profile_behind_the_proxy_is_refused_before_the_gate(world, monkeypatch):
    real = profile.read

    def read(lane, tool, root=None, catalog_profile=None):
        if (lane, tool, catalog_profile) == ("web", "signin", "account"):
            prof, relpath, _ = real(lane, tool, root, catalog_profile)
            data = dict(copy.deepcopy(prof.data), proxy={"mode": "terminate", "max_exchanges": 8, "max_log_bytes": 1 << 20,
                                                          "max_body": 0, "max_reply": 1 << 20})
            return profile.Profile(data), relpath, yaml.safe_dump(data).encode()
        return real(lane, tool, root, catalog_profile)

    monkeypatch.setattr(profile, "read", read)
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    for dry_run in (True, False):
        result = world.run(dry_run=dry_run)
        assert (result.status, result.reasons) == ("refused", [run.TOKEN_BEHIND_PROXY])
    assert world.opened == []


# --- the canary appears nowhere --------------------------------------------------------------------------------------


def test_the_password_and_the_session_appear_nowhere_the_harness_writes(world, tmp_path):
    result = world.run()
    assert result.status == "done", (result.reasons, result.detail)
    chain = audit.chain_path(ENGAGEMENT).read_bytes()
    evidence = sealed.evidence_bytes(ENGAGEMENT, result.evidence_sha256)
    assert evidence == signin_line(world.session)
    texts = [chain, json.dumps(audit.read(ENGAGEMENT)).encode(), sealed.text(result.record).encode(), evidence,
             *world.stored, json.dumps(result.argv).encode()]
    for secret in (world.password, world.session, world.secret):
        for form in forms(secret):
            assert not [n for n, text in enumerate(texts) if form in text], form
            # The docker command, its environment, the test's own files (the Knight home among them), the record, the
            # chain and the evidence, as the token tests search them.
            assert _token_places(world, result, tmp_path, token=form) == [], form


# --- the credential buffer is zeroed ---------------------------------------------------------------------------------


def test_the_password_and_its_watch_are_zero_after_a_signin_call(world):
    result = world.run()
    assert result.status == "done", (result.reasons, result.detail)
    (opened,) = world.opened
    assert _zeroed(opened.key)
    _one_watch_zeroed(world)


def _one_watch_zeroed(world):
    # One watch, the password's length: zeroed once searched and again as the call ends, all zero both times.
    assert world.zeroed and all(b is world.zeroed[0] for b in world.zeroed)
    assert len(world.zeroed[0]) == len(world.password) and _zeroed(world.zeroed[0]) and world.zeroed[0] is not world.opened[0].key


def test_the_password_and_its_watch_are_zero_after_a_call_refused_once_it_was_opened(world, idle_daemons):
    # A halt lands once the tool's guard is up: the password is open, the commit refuses the start, and no frame is fed.
    world.fake.on_guard_start = lambda r: None if r.resolving else audit.halt(ENGAGEMENT, "stand-in halt", "operator-1")
    result = world.run()
    assert result.status in ("refused", "halted"), (result.status, result.reasons)
    assert world.fed == [] and [t.key_stdin for t in _tools(world.fake)] == [None] * len(_tools(world.fake))
    (opened,) = world.opened
    assert _zeroed(opened.key)
    _one_watch_zeroed(world)


# --- the real gate: no signed approval, no password ------------------------------------------------------------------


@needs_opa
def test_a_signin_call_with_no_signed_approval_is_refused_by_the_gate_and_never_opens_the_password(world, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", REAL_ASK)
    result = world.run()
    assert result.status == "refused" and result.gate_refused, (result.status, result.reasons)
    assert any("signs in as a test account" in r and "needs a signed approval" in r for r in result.reasons), result.reasons
    assert world.opened == [] and world.fed == [] and [t for t in _tools(world.fake) if t.tool_box is not None] == []


# --- the tool's standard input ends right after the one frame --------------------------------------------------------


def _signin_process(tmp_path, port, feed, timeout):
    return daemons.bounded([sys.executable, "-B", str(SCRIPT), *argv(port, session_kind="cookie")], timeout,
                           (1 << 20, 1 << 16), lambda proc: proc.kill(), childenv.child_env(tmp_path / "child"), feed=feed)


def test_key_feed_closes_the_tools_standard_input_after_the_frame_so_the_real_tool_proceeds(tmp_path):
    # The sign-in tool reads one byte past its frame to see that nothing follows, so it waits for the end of its input.
    # container.key_feed, run through daemons' writer as Docker.run runs it, ends that input once the frame is written.
    acct = Account()
    secret = f"{acct.user}:{acct.password}".encode()
    credential = broker.Credential("0123456789abcdef", bytearray(secret))
    with Lab(acct.replies()) as server:
        began = time.monotonic()
        proc = _signin_process(tmp_path, server.port, container.key_feed(credential), timeout=60)
        took = time.monotonic() - began
    assert proc.returncode == 0 and proc.stderr == b"", proc.stderr[:300]
    (record,) = parse.signin_v1(proc.stdout)
    assert record["error"] is None and record["session_sha256"] == hashlib.sha256(acct.session.encode()).hexdigest()
    assert took < 30 and _zeroed(credential.key)

    # The control: the same frame with the pipe held open until the process ends, so the tool never sees the end of
    # its input and is killed at a short timeout. The end of input is what lets the tool go on.
    held = bytearray(secret)

    def open_feed(pipe, ended):
        broker.write_frame(pipe, held)
        ended.wait()

    with Lab(acct.replies()) as server, pytest.raises(subprocess.TimeoutExpired):
        _signin_process(tmp_path, server.port, open_feed, timeout=3)


# --- The account is held to the call's target, other profiles take none, a dry run opens nothing, and
# an error word fails the call. Each test below failed before the fix, but the dry run's, which holds what 4b did. ---

TWO_TARGETS = ["juice-shop.lab.test", "shop-two.lab.test"]


def signed_targets(tmp_path, targets, *entries, name):
    """signed_scope, with the scope's targets replaced by `targets`."""
    path = tmp_path / f"{name}.yaml"
    doc = accounts_doc(*entries)
    doc["scope"]["targets"] = list(targets)
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / f"{name}.key", tmp_path / f"{name}.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), public


@pytest.mark.parametrize("dry_run", [False, True])
def test_an_account_listed_for_another_target_of_the_scope_is_refused_before_the_gate(world, monkeypatch, tmp_path, dry_run):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    signed, public = signed_targets(tmp_path, TWO_TARGETS, dict(CUSTOMER, target="shop-two.lab.test"), name="other")
    assert accounts.listed(signed, "customer", "shop-two.lab.test") and not accounts.listed(signed, "customer", "juice-shop.lab.test")
    result = run.execute(world.call(), signed, public, dry_run=dry_run)
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_UNLISTED])
    assert world.opened == [] and _tools(world.fake) == []


def test_a_range_entry_gives_a_host_header_that_names_the_calls_address(world, tmp_path):
    # The Host header is built from the call's own target, the one the gate approves and the guard opens, and never
    # from the entry's text, which here is a range.
    signed, public = signed_targets(tmp_path, ["juice-shop.lab.test", "172.18.0.0/24"],
                                    dict(CUSTOMER, target="172.18.0.0/24"), name="range")
    result = run.execute(world.call(target="172.18.0.2"), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    flags = dict(zip(result.argv[2::2], result.argv[3::2], strict=True))
    assert (flags["--host-header"], flags["--target"]) == ("172.18.0.2:3000", "172.18.0.2")


@pytest.mark.parametrize("dry_run", [False, True])
def test_another_tools_call_that_names_a_listed_account_is_refused_before_the_gate(world, monkeypatch, dry_run):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    call = {"engagement": ENGAGEMENT, "run_id": "z1", "lane": "web", "tool": "zap", "profile": "baseline",
            "target": "juice-shop.lab.test", "account": "customer",
            "inputs": {"scheme": "http", "port": 3000, "spider_minutes": 1, "max_depth": 3}}
    result = world.run(call, dry_run=dry_run)
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_NOT_SIGNIN])
    assert run.ACCOUNT_NOT_SIGNIN == ("this profile uses no test account: only the profiles of the account route's table, the "
                                      "sign-in, the invoke-atomic run and the caldera-import import, do, so its call names no "
                                      "account")
    assert world.opened == [] and _tools(world.fake) == []


def test_a_dry_run_of_a_signin_call_never_opens_the_password_and_feeds_nothing(world, monkeypatch):
    monkeypatch.setattr(accounts, "resolve", _never("accounts.resolve"))
    result = world.run(dry_run=True)
    assert result.status == "dry_run", result.reasons
    # The dry run's command line holds every slot but the address, which only the lookup gives.
    assert result.argv[4:] == SIGNIN_ARGV[4:]
    assert world.opened == [] and world.fed == [] and _tools(world.fake) == []


# Each word of the sign-in tool's list, the fixed sentence it fails the call in, its failure word and its class. A word
# the target or the network caused is the tool's own failed result, filed as the MCP call client's unsent or unread
# call is (tool_exit, class tool); a word that is Knight's own (an argument, a proxy or a frame the harness built, or
# the tool's own fault) is filed as Knight's (harness, class infra_fatal), which nothing counts against the target.
SIGNIN_WORDS = {
    "bad_argument": ("the sign-in tool refused an argument the harness gave it and made no connection", "harness", failure.INFRA_FATAL),
    "proxy_refused": ("the sign-in tool refused a proxy, since it dials the approved address alone, and made no connection", "harness", failure.INFRA_FATAL),
    "bad_frame": ("the sign-in tool refused the frame the harness wrote on its standard input and made no connection", "harness", failure.INFRA_FATAL),
    "refused": ("the sign-in tool could not connect to the target", "tool_exit", failure.TOOL),
    "tls_failed": ("the target's certificate did not check against the pinned bundle for the approved name, or its TLS "
                   "handshake failed, so the sign-in tool sent nothing", "tool_exit", failure.TOOL),
    "timeout": ("a send of the sign-in tool ran past its deadline", "tool_exit", failure.TOOL),
    "bad_reply": ("the target sent a reply the sign-in tool does not read as one HTTP/1.x reply", "tool_exit", failure.TOOL),
    "reply_too_large": ("the target sent a reply longer than the sign-in tool reads", "tool_exit", failure.TOOL),
    "redirect": ("the target answered the sign-in or its check with a redirect, which the sign-in tool never follows; a site may "
                 "answer a good password so, and Knight counts it as a failed try", "tool_exit", failure.TOOL),
    "check_refused": ("the target answered the sign-in's check with a status outside 2xx, so the session is not shown to work", "tool_exit", failure.TOOL),
    "check_open": ("the target answered the sign-in's check path 2xx with no session too, so the check does not show that the "
                   "login worked: name a check_path that refuses a request with no session", "tool_exit", failure.TOOL),
    "login_refused": ("the target answered the sign-in 401 or 403, so it refused the account's user name or password; another "
                         "try with the same password may lock the account", "tool_exit", failure.TOOL),
    "no_session": ("the target's sign-in reply carries no session by the account's rule, and is no 401 or 403", "tool_exit", failure.TOOL),
    "second_cookie": ("the target's sign-in reply sets the session cookie more than once", "tool_exit", failure.TOOL),
    "bad_session": ("the target's sign-in reply gives a session out of form, or names its field twice", "tool_exit", failure.TOOL),
    "fault": ("the sign-in tool failed in its own code", "harness", failure.INFRA_FATAL),
}


def error_line(word):
    """A line signin_v1 takes that carries `word`: a sign-in status where the word needs one, every other value null."""
    if word in ("check_refused", "check_open"):
        # A session the check refused, or that a stranger got too: the words whose line carries a session and a check.
        return json.dumps({"signin_status": 200, "check_status": 401 if word == "check_refused" else 200, "session_sha256": hashlib.sha256(b"s").hexdigest(),
                           "check_body_sha256": hashlib.sha256(b"").hexdigest(), "check_body_bytes": 0,
                           "error": word, "nonce": LINE_NONCE}).encode() + b"\n"
    status = 302 if word == "redirect" else 401 if word == "login_refused" else 200 if word in parse.SIGNIN_SESSION_ERRORS else None
    return json.dumps({"signin_status": status, "check_status": None, "session_sha256": None, "check_body_sha256": None,
                       "check_body_bytes": None, "error": word, "nonce": LINE_NONCE}).encode() + b"\n"


def _replay_words():
    """containers/signin/signin.py SIGNIN_ERRORS, read from its source, which is never imported here."""
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    (value,) = [n.value for n in tree.body if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["SIGNIN_ERRORS"]]
    return ast.literal_eval(value)


def test_the_error_words_are_one_closed_set_in_the_tool_the_parser_and_the_run_loop():
    assert _replay_words() == parse.SIGNIN_ERRORS
    assert tuple(run.SIGNIN_FAILURES) == parse.SIGNIN_ERRORS == tuple(SIGNIN_WORDS)
    assert run.SIGNIN_FAILURES == SIGNIN_WORDS
    assert {w for w, (_, _, cls) in SIGNIN_WORDS.items() if cls == failure.INFRA_FATAL} == {*parse.SIGNIN_BEFORE, "fault"}
    assert {"tool_exit", "harness"} <= set(run.FAILURES)


@pytest.mark.parametrize("word", list(SIGNIN_WORDS))
def test_an_error_word_fails_the_call_once_in_its_fixed_sentence_and_class(world, word):
    world.fake.answers["signin.account"] = lambda r: error_line(word)
    result = world.run()
    reason, failed, cls = SIGNIN_WORDS[word]
    assert (result.status, result.reasons, result.failure_class) == ("failed", [reason], cls)
    body = sealed.body(result.record)
    assert body["failure"] == failed and "signins" not in body and result.signins is None
    entry = _entry(result)
    assert (entry["status"], entry["failure_class"]) == ("failed", cls) and "session_sha256" not in entry
    # Not retried: the tool ran once and the password was opened once.
    assert len([t for t in _tools(world.fake) if t.tool_box is not None]) == 1 and len(world.opened) == 1
    chain = audit.chain_path(ENGAGEMENT).read_bytes()
    texts = [chain, json.dumps(audit.read(ENGAGEMENT)).encode(), sealed.text(result.record).encode()]
    for secret in (world.password, world.secret):
        for form in forms(secret):
            assert not [n for n, text in enumerate(texts) if form in text], form


# The real tool's line and exit code for each of Knight's own words, and for refused, a word the target
# caused, fed to the run loop as the container gave them. Knight's own words fail the call as harness, class
# infra_fatal, by the line. These failed before the commit that made the tool exit 0 whenever it printed its line: the
# tool exited 2, or 1 for fault, and the run loop filed the non-zero exit as tool_exit, class tool, before it read the line.
@pytest.mark.parametrize("word", list(WORD_RUNS))
def test_the_real_tools_line_and_exit_code_fail_the_call_in_the_words_class(world, tmp_path, word):
    proc = word_run(word, tmp_path / "child")
    world.fake.answers["signin.account"] = lambda r: (proc.returncode, proc.stdout, proc.stderr)
    result = world.run()
    reason, failed, cls = SIGNIN_WORDS[word]
    assert (result.status, result.reasons, result.failure_class) == ("failed", [reason], cls)
    assert sealed.body(result.record)["failure"] == failed and _entry(result)["failure_class"] == cls
    assert (failed, cls) == (("tool_exit", failure.TOOL) if word == "refused" else ("harness", failure.INFRA_FATAL))
    assert result.exit_code == proc.returncode == 0


# --- A password's form, its handle and the account it belongs to ---------------------------------------------------------------


# The real tool's line for a check the target refused fails the call once, as tool_exit, class tool, and
# files no sign-in. Failed before: the tool printed no word for it and the call was done.
def test_a_check_the_target_refused_fails_the_call_once_as_the_tools_result(world, tmp_path):
    acct = Account()
    refused = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    with Lab({**acct.replies(), ("GET", "/rest/user/whoami"): refused}) as server:
        proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *argv(server.port)], input=acct.stdin(),
                              capture_output=True, timeout=90, check=False, env=childenv.child_env(tmp_path / "child"))
    assert json.loads(proc.stdout)["error"] == "check_refused", proc.stdout[:300]
    world.fake.answers["signin.account"] = lambda r: (proc.returncode, proc.stdout, proc.stderr)
    result = world.run()
    reason, failed, cls = SIGNIN_WORDS["check_refused"]
    assert (result.status, result.reasons, result.failure_class) == ("failed", [reason], cls)
    assert (failed, cls) == ("tool_exit", failure.TOOL)
    assert sealed.body(result.record)["failure"] == failed and result.signins is None
    assert len([t for t in _tools(world.fake) if t.tool_box is not None]) == 1 and len(world.opened) == 1


ACCOUNT_PORT_WORDS = ("the signed scope's sign-in step for this call's test account names another port than the call's, "
                      "so nothing signs in")


# The scope's sign-in step names the port the password may be sent to, and a call to another port is refused
# before the gate, in fixed words that quote neither port. Failed before: the call ran on any port of the host.
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_signin_call_to_another_port_of_the_accounts_host_is_refused_before_the_gate(world, monkeypatch, dry_run):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = world.run(world.call(inputs={"scheme": "http", "port": 8081}), dry_run=dry_run)
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_PORT])
    assert run.ACCOUNT_PORT == ACCOUNT_PORT_WORDS and "8081" not in run.ACCOUNT_PORT and "3000" not in run.ACCOUNT_PORT
    assert world.opened == [] and _tools(world.fake) == []


@pytest.mark.parametrize("port, allowed", [(3000, True), (3001, False)])
def test_a_range_entry_takes_its_own_port_alone(world, monkeypatch, tmp_path, port, allowed):
    signed, public = signed_targets(tmp_path, ["juice-shop.lab.test", "172.18.0.0/24"],
                                    dict(CUSTOMER, target="172.18.0.0/24"), name="range")
    if not allowed:
        monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = run.execute(world.call(target="172.18.0.9", inputs={"scheme": "http", "port": port}), signed, public, dry_run=True)
    if allowed:
        assert result.status == "dry_run", result.reasons
        assert "172.18.0.9:3000" in result.argv
    else:
        assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_PORT])
    assert world.opened == []


# A password removed or replaced between its opening and the commit is refused at the commit, under the
# chain's lock, as a token is: no start entry is written and no frame reaches the tool. Failed before: the call
# committed and signed in with the key the chain had just removed.
@pytest.mark.parametrize("change", ["removed", "replaced"])
def test_a_password_removed_or_replaced_after_it_was_opened_is_refused_at_the_commit(world, idle_daemons, change):
    added = []

    def move(r):
        if r.resolving:
            return
        if change == "removed":
            accounts.remove(ENGAGEMENT, "customer", world.signed)
        else:
            added.append(accounts.add(ENGAGEMENT, "customer", bytearray(USER + b":" + canary()), world.signed))

    world.fake.on_guard_start = move
    result = world.run()
    want = (f"the audit chain no longer names key {world.key_id} live for engagement {ENGAGEMENT} the call's test account: it "
            "was removed or replaced after the call opened it, so nothing signs in")
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [want])
    assert not [e for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    assert world.fed == [] and [t.key_stdin for t in _tools(world.fake)] == [None] * len(_tools(world.fake))
    (opened,) = world.opened
    assert opened.key_id == world.key_id and _zeroed(opened.key)
    assert [e["op"] for e in _key_entries()] == ["added", "removed" if change == "removed" else "added"]


# Guards no test reached before. Each of these passed against the code as it stood; each fails with its
# guard taken out.
def test_a_target_that_gives_no_host_header_is_refused_before_the_gate(world, monkeypatch, tmp_path):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    signed, public = signed_targets(tmp_path, ["shop_two.lab.test"], dict(CUSTOMER, target="shop_two.lab.test"), name="host")
    assert accounts.listed(signed, "customer", "shop_two.lab.test")
    result = run.execute(world.call(target="shop_two.lab.test"), signed, public, dry_run=True)
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_HOST])
    assert world.opened == [] and _tools(world.fake) == []


def test_two_entries_that_list_one_id_for_the_target_fill_no_slot():
    # scope.verify refuses such a scope, so this reaches account_slots with the entries as given.
    prof = profile.load("web", "signin", catalog_profile="account")
    twice = {"accounts": [CUSTOMER, dict(CUSTOMER, credential_ref="juice-other", signin=dict(ACCOUNT_SIGNIN, path="/other"))]}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(prof, copy.deepcopy(SIGNIN), 3000, twice)
    assert str(refused.value) == run.ACCOUNT_UNLISTED
    assert run.account_slots(prof, copy.deepcopy(SIGNIN), 3000, {"accounts": [CUSTOMER]})["account.path"] == "/rest/user/login"


# The type half of account_slots' port guard. A
# step with no port, or a port that is a bool (True is 1 to Python), is refused, and so is a call port that is a bool.
# scope.verify refuses each such step at the schema, so this reaches account_slots directly. Failed when that half was
# taken out: no port raised KeyError, and a bool equal to the other side as a number filled the slots.
@pytest.mark.parametrize("step_port, call_port", [(None, 3000), (True, 1), (1, True)],
                         ids=["no step port", "bool step port", "bool call port"])
def test_a_step_or_a_call_whose_port_is_not_a_whole_number_fills_no_slot(step_port, call_port):
    prof = profile.load("web", "signin", catalog_profile="account")
    signin = {k: v for k, v in ACCOUNT_SIGNIN.items() if k != "port"} if step_port is None else dict(ACCOUNT_SIGNIN, port=step_port)
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(prof, copy.deepcopy(SIGNIN), call_port, {"accounts": [dict(CUSTOMER, signin=signin)]})
    assert str(refused.value) == run.ACCOUNT_PORT
    assert run.account_slots(prof, copy.deepcopy(SIGNIN), 3000, {"accounts": [CUSTOMER]})["account.path"] == "/rest/user/login"


def test_the_second_proxy_stop_refuses_a_signin_call_before_its_password_is_opened(world, monkeypatch):
    # The first stop reads the profile before the gate; a proxy map that shows only once the gate has been asked twice
    # (the call's ask and the ask for the address the lookup found) reaches the second stop alone.
    real, held, asks = profile.read, [], []

    def read(lane, tool, root=None, catalog_profile=None):
        prof, relpath, raw = real(lane, tool, root, catalog_profile)
        if (lane, tool, catalog_profile) == ("web", "signin", "account"):
            prof = profile.Profile(copy.deepcopy(prof.data))
            held.append(prof)
        return prof, relpath, raw

    def ask(call, s, **k):
        asks.append(call)
        if len(asks) == 2:
            for prof in held:
                prof.data["proxy"] = {"mode": "terminate", "max_exchanges": 8, "max_log_bytes": 1 << 20, "max_body": 0,
                                      "max_reply": 1 << 20}
        return run.gate.Decision(True, [])

    monkeypatch.setattr(profile, "read", read)
    monkeypatch.setattr(run.gate, "ask", ask)
    result = world.run()
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.TOKEN_BEHIND_PROXY])
    assert len(asks) == 2 and held
    assert world.opened == [] and world.fed == [] and [t for t in _tools(world.fake) if t.tool_box is not None] == []


# The three real-gate tests below read the checked-in catalog, which lists signin as
# current.
@needs_opa
def test_the_real_gate_allows_a_signed_signin_and_refuses_one_whose_approval_names_another_account(
        world, monkeypatch, tmp_path):
    # A black_box scope lists no test accounts (gate.rego), so the scope the gate reads here is gray_box.
    path = tmp_path / "gate.yaml"
    doc = accounts_doc(CUSTOMER, dict(ADMIN, signin=ACCOUNT_SIGNIN))
    doc["scope"]["knowledge"] = {"level": "gray_box"}
    path.write_text(yaml.safe_dump(doc))
    key, public = tmp_path / "gate.key", tmp_path / "gate.pub"
    scope.generate_key(key, public)
    scope.sign(path, key)
    signed = scope.verify(path, public)

    def approved(call):
        dry = run.execute(dict(call), signed, public, dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        return approval.sign(dry.call, signed["operator"], key)

    monkeypatch.setattr(run.gate, "ask", REAL_ASK)
    other = approved(world.call(account="admin", run_id="s2"))
    refused = run.execute(world.call(run_id="s2"), signed, public, approval_doc=other)
    assert refused.status == "refused", (refused.status, refused.reasons)
    assert world.opened == [] and world.fed == []
    result = run.execute(world.call(), signed, public, approval_doc=approved(world.call()))
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert len(world.opened) == 1 and world.opened[0].key_id == world.key_id and len(world.fed) == 1


def _accounts_live(monkeypatch):
    """tests/live/test_accounts_live.py itself, loaded by path: its scope builder, call and approval helpers, so what
    the real gate is asked below is what the live run asks, with no second copy. It sits in sys.modules for the test
    alone, as its dataclass needs."""
    import importlib.util

    import livelab

    name = "accounts_live_under_test"
    spec = importlib.util.spec_from_file_location(name, livelab.ROOT / "tests" / "live" / "test_accounts_live.py")
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, name, mod)
    spec.loader.exec_module(mod)
    return mod


# The first live run with the seeder fixed was refused by the gate, since the live fixture signed a
# black_box scope that lists test accounts. The gate was right; this holds the fixture's own scope to it with no lab.
@needs_opa
@pytest.mark.parametrize("level", ["the fixture's own", "black_box"])
def test_the_real_gate_allows_the_live_modules_own_scope_and_refuses_it_at_black_box(home, tmp_path, monkeypatch,  # noqa: F811
                                                                                      level):
    import livelab

    live = _accounts_live(monkeypatch)
    eng = livelab.engagement("acct")
    changes = {"knowledge": {"level": "black_box"}} if level == "black_box" else {}
    _, public, verified = live.signed_scope(tmp_path, eng, **changes)
    assert verified["accounts"] == live.ACCOUNTS
    assert verified["knowledge"] == (live.KNOWLEDGE if not changes else changes["knowledge"])
    w = live.World(tmp_path, eng, public, verified, {})
    call = live.signin_call(w, "customer", "signin-gate")
    signed = live.approved(w, call)
    # The real gate answers the call's first ask; the spy keeps that answer and stops the call there, so nothing after
    # the gate runs: no password is opened and no container or daemon is reached.
    answers = []

    def ask(*args, **kwargs):
        answers.append(REAL_ASK(*args, **kwargs))
        return run.gate.Decision(False, ["stopped by the test after the gate's first answer"])

    monkeypatch.setattr(run.gate, "ask", ask)
    monkeypatch.setattr(accounts, "resolve", lambda *a, **k: pytest.fail("the password was opened"))
    result = run.execute(dict(call), verified, public, approval_doc=signed)
    assert result.status == "refused" and len(answers) == 1, (result.status, result.reasons)
    if changes:
        assert (answers[0].allow, answers[0].reasons) == (False, ["a black_box scope cannot also provide material or test accounts"])
    else:
        assert answers[0].allow and answers[0].reasons == [], answers[0].reasons


# The lab shop's check page reads its session from a cookie named token alone, so the signed scope's
# session says how the tool sends it at the check, and the slot account.session_send carries that to the tool's
# --session-send: header for a session with no send or send header, cookie:<cookie_name> for send cookie. Failed
# before: the profile had no such slot, account_slots built none, and the scope schema took no send.
def _with_session(**session):
    return dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, session={"kind": "bearer", "name": "token", **session}))


@pytest.mark.parametrize("session, slot", [
    ({}, "header"),
    ({"send": "header"}, "header"),
    ({"send": "cookie", "cookie_name": "token"}, "cookie:token"),
    ({"send": "cookie", "cookie_name": "a.b-c_" + "d" * 58}, "cookie:a.b-c_" + "d" * 58),
])
def test_the_session_send_slot_is_built_from_the_scope_entry(session, slot):
    prof = profile.load("web", "signin", catalog_profile="account")
    slots = run.account_slots(prof, copy.deepcopy(SIGNIN), 3000, {"accounts": [_with_session(**session)]})
    assert slots["account.session_send"] == slot
    assert set(slots) == profile.ACCOUNT_SLOTS and "account.session_send" in profile.ACCOUNT_SLOTS


@pytest.mark.parametrize("session", [
    {"send": "cookie"},
    {"send": "cookie", "cookie_name": "a;b"},
    {"send": "cookie", "cookie_name": "a b"},
    {"send": "cookie", "cookie_name": "a=b"},
    {"send": "cookie", "cookie_name": "token\n"},
    {"send": "cookie", "cookie_name": "a" * 65},
    {"send": "cookie", "cookie_name": ""},
    {"send": "cookie", "cookie_name": 7},
    {"send": "header", "cookie_name": "token"},
    {"cookie_name": "token"},
    {"send": "Cookie", "cookie_name": "token"},
    {"send": None},
    {"send": ""},
    {"send": ["cookie"], "cookie_name": "token"},
])
def test_a_session_send_out_of_form_in_the_entry_fills_no_slot(session):
    # scope.verify refuses such an entry at the schema, and scope.sign at account_problem; this reaches account_slots
    # with the entry as given.
    prof = profile.load("web", "signin", catalog_profile="account")
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(prof, copy.deepcopy(SIGNIN), 3000, {"accounts": [_with_session(**session)]})
    assert str(refused.value) == run.NO_SIGNIN_STEP


def test_a_call_that_names_a_session_send_of_its_own_does_not_change_the_slot(world, tmp_path):
    planted = {"session_send": "header", "cookie_name": "evil", "account.session_send": "header",
               "signin": {"session": {"send": "header", "cookie_name": "evil"}}}
    # The entry sends its session as the cookie token; the call's own words for a header send are passed over.
    signed, public = signed_scope(tmp_path, _with_session(send="cookie", cookie_name="token"), name="cookie")
    result = run.execute(world.call(**planted), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.argv[-2:] == ["--session-send", "cookie:token"] and not any("evil" in arg for arg in result.argv)
    # The entry sends it as a header; the call's own words for a cookie send are passed over.
    cookie = {"session_send": "cookie:evil", "cookie_name": "evil", "account.session_send": "cookie:evil",
              "signin": {"session": {"send": "cookie", "cookie_name": "evil"}}}
    result = run.execute(world.call(**cookie), world.signed, world.public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.argv[4:] == SIGNIN_ARGV[4:] and not any("evil" in arg for arg in result.argv)
    # Named as an input, it is no input of the profile, and the call is refused.
    given = world.call()
    given["inputs"]["session_send"] = "cookie:evil"
    assert run.execute(given, world.signed, world.public, dry_run=True).status == "refused"
    assert world.opened == []


def test_the_live_scope_sends_its_session_as_the_cookie_token(monkeypatch):
    live = _accounts_live(monkeypatch)
    assert live.SIGNIN["session"] == {"kind": "bearer", "name": "authentication.token", "send": "cookie",
                                      "cookie_name": "token"}
    prof = profile.load("web", "signin", catalog_profile="account")
    for entry in live.ACCOUNTS:
        call = dict(copy.deepcopy(SIGNIN), target=live.TARGET, account=entry["id"])
        slots = run.account_slots(prof, call, 3000, {"accounts": live.ACCOUNTS})
        assert (slots["account.session_name"], slots["account.session_send"]) == ("authentication.token", "cookie:token")


# The role test's meaning, written down: tests/live/test_accounts_live.py's role test holds that each role reads a page
# of its own, so two roles whose check bodies hash alike fail it. Live run 2 saw exactly that: both accounts signed in,
# and the shop's /rest/user/whoami answered each check, sent with an Authorization bearer header, with {"user":{}}, the
# page of no user, whose SHA-256 is below. No new product rule: the helper is the role test's own last check.
EMPTY_USER_SHA256 = "e436ef2b7de06788f8fc4b305c0a08d3ab7ee580ec3c1057cc9f3fdeac867081"


def test_the_role_test_catches_two_roles_that_read_one_page(monkeypatch):
    live = _accounts_live(monkeypatch)
    assert hashlib.sha256(b'{"user":{}}').hexdigest() == EMPTY_USER_SHA256
    assert live.roles_read_their_own_pages({"customer": EMPTY_USER_SHA256, "administrator": EMPTY_USER_SHA256}) is False
    other = hashlib.sha256(b'{"user":{"id":2}}').hexdigest()
    assert live.roles_read_their_own_pages({"customer": EMPTY_USER_SHA256, "administrator": other}) is True


# The scope's sign-in step names the scheme its password goes over, https when it
# names none, and the call's scheme input, which the profile gives no default, must be that one, or the call is
# refused before the gate in fixed words that quote neither; the Host header names the port only when it is not the
# scheme's own. Failed before: account_slots read no scheme, the profile took http alone, and every header was http's.
ACCOUNT_SCHEME_WORDS = ("the signed scope's sign-in step for this call's test account names another scheme than the "
                        "call's, so nothing signs in; a step that names none signs in over https")


@pytest.mark.parametrize("step, scheme, allowed", [
    (BARE_SIGNIN, "https", True), (BARE_SIGNIN, "http", False), (dict(BARE_SIGNIN, scheme="https"), "https", True),
    (ACCOUNT_SIGNIN, "http", True), (ACCOUNT_SIGNIN, "https", False),
])
def test_a_signin_call_takes_the_scheme_its_step_names_and_https_when_it_names_none(world, monkeypatch, tmp_path, step,
                                                                                     scheme, allowed):
    signed, public = signed_scope(tmp_path, dict(BARE_CUSTOMER, signin=step), name="scheme")
    if not allowed:
        monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = run.execute(world.call(inputs={"scheme": scheme, "port": 3000}), signed, public, dry_run=True)
    if not allowed:
        assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.ACCOUNT_SCHEME])
        assert run.ACCOUNT_SCHEME == ACCOUNT_SCHEME_WORDS and world.opened == [] and _tools(world.fake) == []
        return
    assert result.status == "dry_run", result.reasons
    flags = dict(zip(result.argv[2::2], result.argv[3::2], strict=True))
    assert flags["--scheme"] == scheme and flags["--host-header"] == "juice-shop.lab.test:3000"


def test_an_https_step_on_the_schemes_own_port_sends_no_port_in_the_host_header(world, tmp_path):
    signed, public = signed_scope(tmp_path, dict(BARE_CUSTOMER, signin=dict(BARE_SIGNIN, port=443)), name="own")
    result = run.execute(world.call(inputs={"scheme": "https", "port": 443}), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    flags = dict(zip(result.argv[2::2], result.argv[3::2], strict=True))
    assert (flags["--scheme"], flags["--port"], flags["--host-header"]) == ("https", "443", "juice-shop.lab.test")


def test_a_signin_call_with_no_scheme_input_is_refused(world, monkeypatch):
    monkeypatch.setattr(run.gate, "ask", _never("the gate"))
    result = world.run(world.call(inputs={"port": 3000}), dry_run=True)
    assert result.status == "refused" and world.opened == [] and _tools(world.fake) == []
    assert profile.load("web", "signin", catalog_profile="account").data["inputs"]["scheme"] == {
        "type": "enum", "values": ["http", "https"]}


# --- The swap profile and its owner account ---------------------------------------------------
# A two-account read names its account and the owner whose object it reads, both listed for the call's target and
# signing in by one step, and the object by an origin-form path and a marker, each a typed input in the argument hash.
# Each test below failed before: the sign-in tool had no swap profile, account_slots read no owner_account, and the
# profile had no object_path or marker input.

OWNER = dict(CUSTOMER, id="owner", role="owner", credential_ref="juice-owner")
OBJECT_PATH, MARKER = "/api/notes/1", "knight-lab-note-of-owner"
SWAP = dict(SIGNIN, run_id="w1", profile="swap", owner_account="owner",
            inputs={"scheme": "http", "port": 3000, "method": "GET", "object": OBJECT_PATH, "marker": MARKER})
SWAP_ARGV = ["signin", "--swap", "--address", "172.18.0.2", "--host-header", "juice-shop.lab.test:3000", "--target",
             "juice-shop.lab.test", "--scheme", "http", "--port", "3000", "--kind", "json", "--path", "/rest/user/login",
             "--username-field", "email", "--password-field", "password", "--session-kind", "bearer", "--session-name",
             "token", "--check-path", "/rest/user/whoami", "--session-send", "header", "--request-method", "GET",
             "--request-path", OBJECT_PATH, "--marker", MARKER]


def item_of(call: dict) -> dict:
    """The access_control item that names this swap call: its target, scheme, port, object, marker and two accounts."""
    i = call["inputs"]
    return {"target": call["target"], "scheme": i["scheme"], "port": i["port"], "path": i["object"], "account": call["account"],
            "owner_account": call["owner_account"], "marker": i["marker"]}


def swap_profile() -> profile.Profile:
    return profile.load("web", "signin", catalog_profile="swap")


def test_a_swap_call_fills_one_steps_slots_and_its_object_into_the_command_line(world, tmp_path):
    signed, public = signed_scope(tmp_path, CUSTOMER, OWNER, name="swap", access=[item_of(SWAP)])
    result = run.execute(copy.deepcopy(SWAP), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    # A dry run resolves no address, so the address slot stays unfilled; every other word is the profile's with the slots.
    assert result.argv[:3] == SWAP_ARGV[:3] and result.argv[4:] == SWAP_ARGV[4:]
    # HEAD too, and the marker and the object are in the argument hash: another of either is another call.
    head = run.execute(dict(copy.deepcopy(SWAP), inputs=dict(SWAP["inputs"], method="HEAD")), signed, public, dry_run=True)
    assert head.argv[head.argv.index("--request-method") + 1] == "HEAD"
    hashes = {result.call["args_sha256"], head.call["args_sha256"]}
    for n, change in enumerate(({"object": "/api/orders/1"}, {"marker": "knight-lab-order-of-owner"})):
        # Each under a scope that lists it; one object listed twice for one pair is refused, so apart.
        call = dict(copy.deepcopy(SWAP), inputs=dict(SWAP["inputs"], **change))
        listed, its_public = signed_scope(tmp_path, CUSTOMER, OWNER, name=f"swap-{n}", access=[item_of(call)])
        other = run.execute(call, listed, its_public, dry_run=True)
        assert other.status == "dry_run", other.reasons
        hashes.add(other.call["args_sha256"])
    assert len(hashes) == 4


@pytest.mark.parametrize("change, reason", [
    ({"owner_account": None}, "NO_OWNER"),
    ({"owner_account": ""}, "NO_OWNER"),
    ({"owner_account": "nobody"}, "OWNER_UNLISTED"),
    ({"owner_account": "customer"}, "OWNER_IS_ACCOUNT"),
    ({"owner_account": "stepped"}, "OWNER_STEP"),
])
def test_a_swap_whose_owner_is_missing_unlisted_the_account_or_on_another_step_fills_no_slot(change, reason):
    stepped = dict(OWNER, id="stepped", credential_ref="juice-stepped", signin=dict(ACCOUNT_SIGNIN, path="/other"))
    call = {k: v for k, v in dict(copy.deepcopy(SWAP), **change).items() if v is not None}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(swap_profile(), call, 3000, {"accounts": [CUSTOMER, OWNER, stepped]})
    assert str(refused.value) == getattr(run, reason)
    assert run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, listed_swap_scope(ITEM))["account.path"] == "/rest/user/login"


def test_an_owner_account_on_any_other_profile_is_refused():
    account = profile.load("web", "signin", catalog_profile="account")
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(account, dict(copy.deepcopy(SIGNIN), owner_account="owner"), 3000, {"accounts": [CUSTOMER, OWNER]})
    assert str(refused.value) == run.OWNER_NOT_SWAP
    zap = profile.load("web", "zap", catalog_profile="baseline")
    call = {"lane": "web", "tool": "zap", "profile": "baseline", "target": "juice-shop.lab.test", "owner_account": "owner"}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(zap, call, 3000, {"accounts": [CUSTOMER, OWNER]})
    assert str(refused.value) == run.ACCOUNT_NOT_SIGNIN


@pytest.mark.parametrize("change", [
    {"object": "api/notes/1"}, {"object": "//elsewhere.lab.test/x"}, {"object": "/api/../admin"}, {"object": "/api/./x"},
    {"object": "/api/notes/1#x"}, {"object": "http://elsewhere.lab.test/"}, {"object": "/api notes"},
    {"object": "/" + "a" * 1024}, {"object": 1}, {"marker": "a.b.c.d.e.f"}, {"marker": "short"}, {"marker": "/api/notes"},
    {"marker": "m" * 65}, {"marker": "knight lab"}, {"method": "POST"}, {"method": "DELETE"},
])
def test_a_swap_object_marker_or_method_out_of_form_is_refused_in_words_that_quote_none_of_it(change):
    # The control: the call's own inputs pass, so each refusal below is the changed value's.
    assert swap_profile().values(dict(SWAP["inputs"]))["object"] == OBJECT_PATH
    with pytest.raises(profile.ProfileError) as refused:
        swap_profile().values(dict(SWAP["inputs"], **change))
    # A path or a marker is any text a caller wrote, so its refusal quotes none of it; a method is a closed word.
    value = change.get("object", change.get("marker"))
    assert not (isinstance(value, str) and len(value) >= 6 and value in str(refused.value))


def test_the_object_and_marker_rules_sit_inside_the_tools_own():
    # The harness's rules are as narrow as the tool's or narrower: every object it takes is an origin form path the tool
    # takes, and its marker rule is the tool's own pattern.
    tool = ast.parse(SCRIPT.read_text(encoding="utf-8"))
    consts = {t.id: n.value for n in tool.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
    tool_marker = consts["MARKER"].args[0].value
    assert profile.MARKER.pattern == tool_marker
    import re as _re
    tool_path = _re.compile(consts["REQUEST_PATH"].args[0].value)
    for good in ("/api/notes/1", "/", "/api/items?name=pear&kind=fruit", "/a-b_c~d.e/f"):
        assert profile.OBJECT_PATH.fullmatch(good) and tool_path.fullmatch(good), good
    assert profile.OBJECT_PATH_MAX == consts["REQUEST_PATH_MAX"].value


# --- Both passwords, both watched, the owner in the chain, and swaps routed --------------
# A swap call opens the owner's sealed password beside the account's once the gate has allowed it, hands the tool the
# owner's frame first, searches its output for either, names the owner and the owner's key id in its chain entry, and
# files the tool's line in the record field swaps; an error word fails the call as a sign-in's does. Each test below
# failed before: the run loop opened one password, fed one frame and refused the field swaps.

OWNER_USER = b"owner@example.test"


def swap_line(error: str | None = None) -> bytes:
    read = {"status": 200, "body_sha256": hashlib.sha256(b"the note").hexdigest(), "body_bytes": 8, "marker_seen": True}
    one = {"owner": read, "actor": read, "none": dict(read, status=401, marker_seen=False)}
    rounds = None if error else [one, one, one]
    return json.dumps({"owner_signin_status": 401 if error else 200, "actor_signin_status": None if error else 200,
                       "checks": None if error else [{"owner": 200, "actor": 200, "none": 401}] * 2,
                       "rounds": rounds, "error": error, "nonce": LINE_NONCE}).encode() + b"\n"


@pytest.fixture
def swap_world(world, tmp_path, monkeypatch):
    return make_swap_world(world, tmp_path, monkeypatch)


def make_swap_world(world, tmp_path, monkeypatch):
    """The world with the owner listed beside the customer on one step, the owner's password sealed, the stand-in
    answering the swap's line, and a feed spy that reads a pair: the swap_world fixture's body. The swap's error
    word shares the sign-in's exit, so tests/test_run.py REFUSAL_ARMS reaches that exit through the sign-in alone."""
    world.signed, world.public = signed_scope(tmp_path, CUSTOMER, OWNER, name="swapworld", access=[item_of(SWAP)])
    # As if an account call had shown each password; REAL_SHOWN is the rule itself, which its own tests take.
    monkeypatch.setattr(accounts, "shown", lambda entries, key_id: True, raising=False)
    # The customer's password is sealed already under the same id and target, so its key id stands.
    world.owner_secret = OWNER_USER + b":" + canary()
    world.owner_key_id = accounts.add(ENGAGEMENT, "owner", bytearray(world.owner_secret), world.signed)
    world.fake.answers["signin.swap"] = lambda r: swap_line()
    world.pairs = []
    real_feed = container.keys_of

    def key_feed(credential):
        keys = real_feed(credential)
        world.pairs.append([bytes(k.key) for k in keys])

        def fed(pipe, ended):
            for k in keys:
                broker.write_frame(pipe, k.key)
            for k in keys:
                k.zero()
        return fed

    monkeypatch.setattr(container, "key_feed", key_feed)
    world.swap = lambda **change: {k: v for k, v in dict(copy.deepcopy(SWAP), **change).items() if v is not None}
    return world


def test_a_swap_call_feeds_the_owners_frame_then_the_accounts_and_files_its_swaps(swap_world):
    w = swap_world
    result = w.run(w.swap())
    assert result.status == "done", (result.reasons, result.detail)
    (tool,) = [r for r in _tools(w.fake) if r.tool_box is not None]
    assert tool.key_stdin == frame(w.owner_secret) + frame(w.secret)
    assert w.pairs == [[w.owner_secret, w.secret]]
    # The run loop names each record's target, as it does a sign-in's; the rest is the parser's record.
    assert [{k: v for k, v in r.items() if k != "target"} for r in result.swaps] == parse.swap_v1(swap_line())
    assert {r["target"] for r in result.swaps} == {"juice-shop.lab.test"} and result.signins is None
    assert sealed.body(result.record)["swaps"] == result.swaps
    entry = _entry(result)
    assert (entry["account"], entry["owner_account"]) == ("customer", "owner")
    assert (entry["credential_key_id"], entry["owner_credential_key_id"]) == (w.key_id, w.owner_key_id)
    # Both passwords were opened and both are zeroed once the call ends; neither is spent.
    assert len(w.opened) == 2 and all(not any(p.key) for p in w.opened)
    assert records.open_tool_key(ENGAGEMENT, accounts.sealed_source(ENGAGEMENT, "owner", w.signed)) == (w.owner_key_id, bytearray(w.owner_secret))


def test_a_swap_whose_output_holds_the_owners_password_is_withheld(swap_world):
    w = swap_world
    owner_password = w.owner_secret.split(b":", 1)[1]
    w.fake.answers["signin.swap"] = lambda r: swap_line()[:-1] + b" " + owner_password + b"\n"
    result = w.run(w.swap())
    assert result.status == "failed" and run.PASSWORD_IN_OUTPUT in result.reasons, result.reasons
    assert all(owner_password not in stored for stored in w.stored)


def test_a_swap_line_with_an_error_word_fails_the_call_in_the_sign_ins_words(swap_world):
    w = swap_world
    w.fake.answers["signin.swap"] = lambda r: swap_line("no_session")
    result = w.run(w.swap())
    assert result.status == "failed" and result.reasons == [run.SIGNIN_FAILURES["no_session"][0]], result.reasons
    assert result.swaps is None


def test_a_swap_whose_owner_has_no_sealed_password_is_refused_before_the_tool(swap_world, tmp_path):
    w = swap_world
    other = dict(OWNER, id="unsealed", credential_ref="juice-unsealed")
    w.signed, w.public = signed_scope(tmp_path, CUSTOMER, OWNER, other, name="unsealed", access=[item_of(dict(SWAP, owner_account="unsealed"))])
    result = w.run(w.swap(owner_account="unsealed"))
    assert result.status == "refused", (result.reasons, result.detail)
    assert not [t for t in _tools(w.fake) if t.tool_box is not None]
    # The account's password was opened once the gate allowed the call, then the owner's open was refused: the refusal
    # is the open's, not an earlier one, and the opened password is zeroed all the same.
    assert len(w.opened) == 1 and result.failure_class == failure.POLICY
    assert all(not any(p.key) for p in w.opened)


def test_a_swap_whose_account_has_no_sealed_password_is_refused_and_never_opens_the_owners(swap_world, tmp_path):
    # Part 6 mutation pin: run.open_passwords returns the account's refusal at once. Without that
    # return the owner's password was opened next and its open, which succeeds, overwrote the refusal: the call ran.
    w = swap_world
    other = dict(CUSTOMER, id="unsealed", credential_ref="juice-unsealed")
    w.signed, w.public = signed_scope(tmp_path, CUSTOMER, OWNER, other, name="unsealed-account", access=[item_of(dict(SWAP, account="unsealed"))])
    result = w.run(w.swap(account="unsealed"))
    assert result.status == "refused", (result.reasons, result.detail)
    assert result.failure_class == failure.POLICY and w.opened == []
    assert not [t for t in _tools(w.fake) if t.tool_box is not None]


# Two account ids sealed with one user's credentials would sign one user in twice, and
# the actor would read its own object. Once both passwords are opened the run loop compares the user names, the bytes
# before the first `:` of each frame, in place, and refuses in fixed words before any container starts. It failed
# before: the call ran.


def test_two_handles_sealing_one_user_name_are_refused_before_any_container_and_the_refusal_holds_no_user_name(swap_world, tmp_path):
    w = swap_world
    twin = dict(OWNER, id="twin", credential_ref="juice-twin")
    w.signed, w.public = signed_scope(tmp_path, CUSTOMER, OWNER, twin, name="twin", access=[item_of(dict(SWAP, owner_account="twin"))])
    # The customer's user name under another handle, with a password of its own.
    accounts.add(ENGAGEMENT, "twin", bytearray(USER + b":" + canary()), w.signed)
    result = w.run(w.swap(owner_account="twin"))
    assert (result.status, result.reasons, result.failure_class) == ("refused", [run.OWNER_SAME_USER], failure.POLICY), (result.reasons, result.detail)
    assert not [t for t in _tools(w.fake) if t.tool_box is not None] and w.pairs == [] and result.swaps is None
    # Both passwords were opened, and both are zeroed all the same.
    assert len(w.opened) == 2 and all(not any(p.key) for p in w.opened)
    texts = [audit.chain_path(ENGAGEMENT).read_bytes(), sealed.text(result.record).encode(), json.dumps(result.reasons).encode(), *w.stored]
    assert not [n for n, text in enumerate(texts) if USER in text]


# --- A swap reads only -------------------------------------------------------------------------
# The method is a closed input of GET and HEAD, so a call naming a state method, or any other, is refused by the run
# loop before the gate is asked, before either password is opened and before any container: the same request goes out
# nine times, so it never changes data. Failed before: no swap profile existed.


@pytest.mark.parametrize("method", [*web.STATE_METHODS, "OPTIONS", "TRACE", "CONNECT", "get"])
def test_a_swap_naming_any_method_but_get_or_head_is_refused_before_a_password_or_a_container(swap_world, method):
    w = swap_world
    result = w.run(w.swap(inputs=dict(SWAP["inputs"], method=method)))
    assert result.status == "refused", (result.reasons, result.detail)
    assert not [t for t in _tools(w.fake) if t.tool_box is not None] and w.opened == [] and w.pairs == []
    assert result.swaps is None


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_swap_reading_by_get_or_head_runs(swap_world, method):
    # The control for the refusals above: the two read methods run the tool.
    w = swap_world
    assert w.run(w.swap(inputs=dict(SWAP["inputs"], method=method))).status == "done"


# Stage 1's later survivors, run at b2205cac1: an owner the scope lists twice, an owner's password
# removed between its opening and the commit, and frames that name no user were never reached.


def test_an_owner_the_scope_lists_twice_for_the_target_is_unlisted():
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, {"accounts": [CUSTOMER, OWNER, dict(OWNER)]})
    assert str(refused.value) == run.OWNER_UNLISTED


def test_a_swap_whose_owners_password_is_removed_after_it_was_opened_is_refused_at_the_commit(swap_world, idle_daemons):
    w = swap_world

    def move(r):
        if not r.resolving:
            accounts.remove(ENGAGEMENT, "owner", w.signed)

    w.fake.on_guard_start = move
    result = w.run(w.swap())
    want = (f"the audit chain no longer names key {w.owner_key_id} live for engagement {ENGAGEMENT} the call's owner account: it "
            "was removed or replaced after the call opened it, so nothing signs in")
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [want]), result.detail
    assert not [e for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    assert not [t for t in _tools(w.fake) if t.key_stdin is not None]


def test_frames_naming_no_user_name_one_user_whatever_their_passwords():
    def cred(key: bytes) -> broker.Credential:
        return broker.Credential("0" * 16, bytearray(key))

    assert run.same_user(cred(b"alice:one"), cred(b"alice:two"))
    assert not run.same_user(cred(b"alice:one"), cred(b"bob:one"))
    # A frame with no `:` names no user, so it matches nothing: not its own twin, nor a user name it begins with.
    assert not run.same_user(cred(b"nocolon"), cred(b"nocolon"))
    assert not run.same_user(cred(b"alice"), cred(b"alic:pw"))


# --- The seeded read in the run loop --------------------------------
# A seed call names its account and its owner as a swap call does, both held by one step, and the object and the one
# member its write sets, each a typed input in the argument hash; it writes one change in its commit and settles the
# change's outcome from the write's status. Each test below failed before 4b: the run loop held an owner for the swap
# row alone, so a seed call naming one was refused in OWNER_NOT_SWAP.

SEED_FIELD = "knight_seed"
SEED = dict(SIGNIN, run_id="d1", profile="seed", owner_account="owner",
            inputs={"scheme": "http", "port": 3000, "object": OBJECT_PATH, "seed_field": SEED_FIELD})
SEED_ARGV = [*SWAP_ARGV[:SWAP_ARGV.index("--request-method")], "--request-path", OBJECT_PATH, "--seed-field", SEED_FIELD]
SEED_ARGV[1] = "--seed"


def seed_item(**change) -> dict:
    """The access_control item that lists the seeded read's object; its marker is the swap's, which a seed names none of."""
    return {"target": SEED["target"], "scheme": "http", "port": 3000, "path": OBJECT_PATH, "account": "customer",
            "owner_account": "owner", "marker": MARKER, **change}


def seed_profile() -> profile.Profile:
    return profile.load("web", "signin", catalog_profile="seed")


def test_a_seed_call_fills_one_steps_slots_its_object_and_its_member_into_the_command_line(world, tmp_path):
    signed, public = signed_scope(tmp_path, CUSTOMER, OWNER, name="seed", access=[seed_item(), seed_item(path="/api/orders/1")])
    result = run.execute(copy.deepcopy(SEED), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.argv[:3] == SEED_ARGV[:3] and result.argv[4:] == SEED_ARGV[4:]
    # The object and the member are in the argument hash: another of either is another call to sign.
    hashes = {result.call["args_sha256"]}
    for change in ({"object": "/api/orders/1"}, {"seed_field": "other_member"}):
        other = run.execute(dict(copy.deepcopy(SEED), inputs=dict(SEED["inputs"], **change)), signed, public, dry_run=True)
        assert other.status == "dry_run", other.reasons
        hashes.add(other.call["args_sha256"])
    assert len(hashes) == 3


@pytest.mark.parametrize("change, reason", [
    ({"owner_account": None}, "NO_OWNER"),
    ({"owner_account": "nobody"}, "OWNER_UNLISTED"),
    ({"owner_account": "customer"}, "OWNER_IS_ACCOUNT"),
    ({"owner_account": "stepped"}, "OWNER_STEP"),
])
def test_a_seed_whose_owner_is_missing_unlisted_the_account_or_on_another_step_fills_no_slot(change, reason):
    stepped = dict(OWNER, id="stepped", credential_ref="juice-stepped", signin=dict(ACCOUNT_SIGNIN, path="/other"))
    call = {k: v for k, v in dict(copy.deepcopy(SEED), **change).items() if v is not None}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(seed_profile(), call, 3000, {"accounts": [CUSTOMER, OWNER, stepped]})
    assert str(refused.value) == getattr(run, reason)
    listed = {"accounts": [CUSTOMER, OWNER], "access_control": [seed_item()]}
    assert run.account_slots(seed_profile(), copy.deepcopy(SEED), 3000, listed)["account.path"] == "/rest/user/login"


# Failed before the fix: the list bound a swap alone, so an approved seeded read, which writes into
# the object, could name any object with any listed pair of accounts, and went over http off the lab.
@pytest.mark.parametrize("access", [None, [], [seed_item(path="/api/notes/2")], [seed_item(account="owner", owner_account="customer")],
                                    [seed_item(port=3001)], [seed_item(scheme="https")], [seed_item(target="other.lab.test")]],
                         ids=["no-list", "empty-list", "another-object", "accounts-swapped", "another-port", "another-scheme",
                              "another-target"])
def test_a_seed_the_signed_list_does_not_name_is_refused(access):
    signed = {"accounts": [CUSTOMER, OWNER], **({} if access is None else {"access_control": access})}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(seed_profile(), copy.deepcopy(SEED), 3000, signed)
    assert str(refused.value) == run.ACCESS_UNLISTED


def test_a_seed_is_matched_with_no_marker_and_a_swap_never_is():
    # The seed names no marker, so its item's own is not compared; a swap that names none is still refused.
    run.access_check(copy.deepcopy(SEED), {"access_control": [seed_item(marker="another-marker-1")]}, marked=False)
    bare = dict(copy.deepcopy(SWAP), inputs={k: v for k, v in SWAP["inputs"].items() if k != "marker"})
    with pytest.raises(profile.ProfileError) as refused:
        run.access_check(bare, {"access_control": [seed_item()]})
    assert str(refused.value) == run.ACCESS_UNLISTED


def test_a_listed_seed_over_http_off_the_lab_is_refused():
    off = "shop.example.test"
    with pytest.raises(profile.ProfileError) as refused:
        run.access_check(dict(copy.deepcopy(SEED), target=off), {"access_control": [seed_item(target=off)]}, marked=False)
    assert str(refused.value) == run.ACCESS_HTTP_OFF_LAB


def seed_line(error: str | None = None, written: int = 204) -> bytes:
    note = b'{"knight_seed": "0123456789abcdef0123456789abcdef"}'
    read = {"status": 200, "body_sha256": hashlib.sha256(note).hexdigest(), "body_bytes": len(note), "canary_seen": True}
    one = {"owner": read, "actor": read, "none": {"status": 401, "body_sha256": hashlib.sha256(b"no").hexdigest(), "body_bytes": 2,
                                                  "canary_seen": False}}
    rounds = None if error else [one, one, one]
    return json.dumps({"owner_signin_status": 401 if error else 200, "actor_signin_status": None if error else 200,
                       "checks": None if error else [{"owner": 200, "actor": 200, "none": 401}] * 2,
                       "seed_status": None if error else written, "canary_sha256": None if error else "c" * 64,
                       "rounds": rounds, "error": error, "nonce": LINE_NONCE}).encode() + b"\n"


def test_a_seed_call_feeds_both_frames_files_its_record_and_logs_its_write_and_its_outcome(swap_world):
    w = swap_world
    w.fake.answers["signin.seed"] = lambda r: seed_line(written=403)
    # Exploit class work needs a rootless runtime, or the operator's word that a rootful one serves (allow_rootful).
    result = w.run(copy.deepcopy(SEED), allow_rootful=True)
    assert result.status == "done", (result.reasons, result.detail)
    (tool,) = [r for r in _tools(w.fake) if r.tool_box is not None]
    assert tool.key_stdin == frame(w.owner_secret) + frame(w.secret)
    assert [{k: v for k, v in r.items() if k != "target"} for r in result.swaps] == parse.seed_v1(seed_line(written=403))
    entry = _entry(result)
    assert (entry["account"], entry["owner_account"]) == ("customer", "owner")
    # The change, written in the commit before the tool started, and its outcome, the write's status the record names.
    (started,) = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]
    assert started["change"]["kind"] == "seed" and started["change"]["member"] == SEED_FIELD
    assert (started["change"]["method"], started["change"]["path"], started["change"]["undo"]) == ("PATCH", OBJECT_PATH, "restore_prior")
    assert entry["change_outcome"] == {"sent": True, "status": 403, "replied": True}


def test_a_seed_line_with_an_error_word_fails_the_call_and_its_outcome_says_to_treat_the_target_as_changed(swap_world):
    w = swap_world
    w.fake.answers["signin.seed"] = lambda r: seed_line("no_session")
    result = w.run(copy.deepcopy(SEED), allow_rootful=True)
    assert result.status == "failed" and result.swaps is None, result.reasons
    assert _entry(result)["change_outcome"] == {"sent": None, "status": None, "replied": None}


# A write answered before a later read failed is
# named in the change log with its status, though the call fails and files no record. Failed before: the
# failure arm left the records unread, so the outcome said nothing was known to be sent.
def test_a_seed_whose_read_failed_after_its_write_was_answered_logs_the_writes_status(swap_world):
    w = swap_world
    whole = json.loads(seed_line(written=200))
    w.fake.answers["signin.seed"] = lambda r: json.dumps({**whole, "checks": whole["checks"][:1], "rounds": whole["rounds"][:1], "error": "timeout"}).encode() + b"\n"
    result = w.run(copy.deepcopy(SEED), allow_rootful=True)
    assert result.status == "failed" and result.swaps is None, result.reasons
    assert _entry(result)["change_outcome"] == {"sent": True, "status": 200, "replied": True}


# The profile holds the member to the tool's pattern before any slot is filled.
@pytest.mark.parametrize("member", ["1note", "a" * 65, "a-b", "", 7])
def test_a_seed_naming_a_member_out_of_the_tools_pattern_is_refused_by_the_profile(world, tmp_path, member):
    signed, public = signed_scope(tmp_path, CUSTOMER, OWNER, name="seed", access=[seed_item()])
    result = run.execute(dict(copy.deepcopy(SEED), inputs=dict(SEED["inputs"], seed_field=member)), signed, public, dry_run=True)
    assert result.status == "refused", result.reasons
    assert any("the seed_field input must be one JSON member name" in r for r in result.reasons), result.reasons


def seed_held_back(tmp_path, monkeypatch):
    """The catalog as it is, with the seed held back (proposed_profiles), for the test of what such a hold does."""
    real = tools.catalog_path
    doc = yaml.safe_load(real().read_text(encoding="utf-8"))
    assert "proposed_profiles" not in doc["catalog"]["tools"]["signin"]
    doc["catalog"]["tools"]["signin"]["proposed_profiles"] = ["seed"]
    copied = tmp_path / "held-back" / "tools.yaml"
    copied.parent.mkdir()
    copied.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(tools, "catalog_path", lambda root=None: copied if root is None else real(root))


@needs_opa
def test_the_real_gate_refuses_a_seed_the_catalog_holds_back_signed_or_not(swap_world, monkeypatch, tmp_path):
    """A profile whose live test has not passed is held back in the catalog, and then no signature lets it run."""
    w = swap_world
    seed_held_back(tmp_path, monkeypatch)
    path = tmp_path / "held.yaml"
    doc = accounts_doc(CUSTOMER, OWNER)
    doc["scope"].update(knowledge={"level": "gray_box"}, access_control=[seed_item()])
    path.write_text(yaml.safe_dump(doc))
    key, public = tmp_path / "held.key", tmp_path / "held.pub"
    scope.generate_key(key, public)
    scope.sign(path, key)
    verified = scope.verify(path, public)
    dry = run.execute(copy.deepcopy(SEED), verified, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    signed = approval.sign(dry.call, verified["operator"], key)
    monkeypatch.setattr(run.gate, "ask", REAL_ASK)
    held = 'tool "signin" holds its profile "seed" back as proposed: its live test has not passed yet, so the gate refuses it'
    for document in (None, signed):
        refused = run.execute(copy.deepcopy(SEED), verified, public, approval_doc=document, allow_rootful=True)
        assert refused.status == "refused" and refused.gate_refused and held in refused.reasons, (refused.status, refused.reasons)
    assert w.opened == [] and w.pairs == [] and [t for t in _tools(w.fake) if t.tool_box is not None] == []


# The real gate on a seed call, which no test asked before. With no
# signed approval it is refused in three reasons, the exploit class's approval, the credential's, and knight-net's, and
# no password is opened; signed, under a gray_box scope that names knight-net as its web_daemon, it runs there, and
# both passwords are fed to its tool.
@needs_opa
def test_the_real_gate_refuses_an_unsigned_seed_in_three_reasons_and_runs_a_signed_one_on_knight_net(swap_world, monkeypatch, tmp_path):
    from test_run import _net_rows, _two_daemons

    w = swap_world

    def gray(name, **more):
        path = tmp_path / f"{name}.yaml"
        doc = accounts_doc(CUSTOMER, OWNER)
        doc["scope"]["knowledge"] = {"level": "gray_box"}
        doc["scope"]["access_control"] = [seed_item()]
        doc["scope"].update(more)
        path.write_text(yaml.safe_dump(doc))
        key, public = tmp_path / f"{name}.key", tmp_path / f"{name}.pub"
        scope.generate_key(key, public)
        scope.sign(path, key)
        return scope.verify(path, public), key, public

    monkeypatch.setattr(run.gate, "ask", REAL_ASK)
    on_lanes, _, lanes_public = gray("lanes")
    refused = run.execute(copy.deepcopy(SEED), on_lanes, lanes_public, allow_rootful=True)
    assert refused.status == "refused" and refused.gate_refused, (refused.status, refused.reasons)
    assert sorted(refused.reasons) == sorted([
        '"signin" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan',
        'a call that signs in as a test account uses a credential and needs a signed approval: knight approve '
        '--call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it',
        "signin/seed is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon lanes"])
    assert w.opened == [] and w.pairs == [] and [t for t in _tools(w.fake) if t.tool_box is not None] == []
    lanes, net, _ = _two_daemons(monkeypatch, tmp_path)
    _net_rows(monkeypatch)
    net.answers["signin.seed"] = lambda r: seed_line()
    on_net, key, public = gray("net", web_daemon="knight-net")
    dry = run.execute(copy.deepcopy(SEED), on_net, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    result = run.execute(copy.deepcopy(SEED), on_net, public, approval_doc=approval.sign(dry.call, on_net["operator"], key), allow_rootful=True)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    (tool,) = [r for r in _tools(net) if r.tool_box is not None]
    assert tool.key_stdin == frame(w.owner_secret) + frame(w.secret)
    assert [r for r in _tools(lanes) if r.tool_box is not None] == []


# --- The upgrade mode's calls ----------------------------------------------------------------
# An upgrade call signs in as one test account whose step gives a session cookie sent as itself, names the socket by
# an origin-form path, and files the tool's one line in the record field upgrades; an error word fails the call as a
# sign-in's does. The run loop refuses any other session before a password is opened or a container built, since a page
# on another site never sends a bearer or a cookie the sign-in tool sets itself. Each test below failed before the fix:
# the upgrade profile named no parser, so the run loop refused it, and account_slots took a bearer account.

COOKIE_CUSTOMER = dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, session={"kind": "cookie", "name": "token"}))
UPGRADE = dict(SIGNIN, run_id="u1", profile="upgrade", inputs={"scheme": "http", "port": 3000, "socket": "/ws"})
UPGRADE_ARGV = ["signin", "--upgrade", "--address", "172.18.0.2", "--host-header", "juice-shop.lab.test:3000", "--target",
                "juice-shop.lab.test", "--scheme", "http", "--port", "3000", "--kind", "json", "--path", "/rest/user/login",
                "--username-field", "email", "--password-field", "password", "--session-kind", "cookie", "--session-name",
                "token", "--session-send", "header", "--socket-path", "/ws"]


def upgrade_profile() -> profile.Profile:
    return profile.load("web", "signin", catalog_profile="upgrade")


def upgrade_line(error: str | None = None) -> bytes:
    """The upgrade mode's line: three whole rounds, or for `error` a sign-in that gave a session and a first handshake
    that ended in that word, or for not_cookie_session nothing at all."""
    shake = {"status": 101, "upgrade_ok": True, "accept_ok": True, "head_sha256": hashlib.sha256(b"head").hexdigest(),
             "head_bytes": 129, "request_sha256": hashlib.sha256(b"request").hexdigest()}
    one = {"own": shake, "foreign_plain": shake, "foreign_fetch": shake,
           "none": dict(shake, status=403, upgrade_ok=False, accept_ok=None)}
    words = {"samesite": "lax", "secure": False, "partitioned": False, "path": "covers", "kept": True}
    if error == "not_cookie_session":
        return json.dumps({"signin_status": None, **dict.fromkeys(words), "rounds": None, "error": error,
                           "nonce": LINE_NONCE}).encode() + b"\n"
    return json.dumps({"signin_status": 200, **words, "rounds": [] if error else [one, one, one], "error": error,
                       "nonce": LINE_NONCE}).encode() + b"\n"


@pytest.fixture
def upgrade_world(world, tmp_path, monkeypatch):
    """The world with the customer's step giving a session cookie sent as itself, and the stand-in answering the
    upgrade's line. The customer's password is sealed already under the same id and target, so its key id stands."""
    world.signed, world.public = signed_scope(tmp_path, COOKIE_CUSTOMER, ADMIN, name="upgradeworld")
    monkeypatch.setattr(accounts, "shown", lambda entries, key_id: True, raising=False)
    world.fake.answers["signin.upgrade"] = lambda r: upgrade_line()
    world.upgrade = lambda **change: {k: v for k, v in dict(copy.deepcopy(UPGRADE), **change).items() if v is not None}
    return world


def test_an_upgrade_call_fills_one_steps_slots_and_its_socket_into_the_command_line(world, tmp_path):
    signed, public = signed_scope(tmp_path, COOKIE_CUSTOMER, name="upgrade")
    result = run.execute(copy.deepcopy(UPGRADE), signed, public, dry_run=True)
    assert result.status == "dry_run", result.reasons
    # A dry run resolves no address, so the address slot stays unfilled; every other word is the profile's with the slots.
    assert result.argv[:3] == UPGRADE_ARGV[:3] and result.argv[4:] == UPGRADE_ARGV[4:]
    # The socket is in the argument hash: another socket is another call.
    other = run.execute(dict(copy.deepcopy(UPGRADE), inputs=dict(UPGRADE["inputs"], socket="/socket.io/")), signed, public, dry_run=True)
    assert other.argv[-1] == "/socket.io/" and other.call["args_sha256"] != result.call["args_sha256"]


@pytest.mark.parametrize("session", [
    {"kind": "bearer", "name": "token"},
    {"kind": "bearer", "name": "token", "send": "cookie", "cookie_name": "token"},
    {"kind": "cookie", "name": "token", "send": "cookie", "cookie_name": "token"},
    {"kind": "cookie", "name": "token", "send": "cookie", "cookie_name": "visitor"},
])
def test_a_bearer_account_is_refused_before_the_call_starts(upgrade_world, tmp_path, session):
    w = upgrade_world
    entry = dict(CUSTOMER, signin=dict(ACCOUNT_SIGNIN, session=session))
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(upgrade_profile(), copy.deepcopy(UPGRADE), 3000, {"accounts": [entry]})
    assert str(refused.value) == run.ACCOUNT_NOT_COOKIE
    # The words quote nothing of the entry.
    assert "token" not in run.ACCOUNT_NOT_COOKIE and "visitor" not in run.ACCOUNT_NOT_COOKIE
    w.signed, w.public = signed_scope(tmp_path, entry, ADMIN, name="notcookie")
    result = w.run(w.upgrade())
    assert (result.status, result.reasons) == ("refused", [run.ACCOUNT_NOT_COOKIE]), (result.reasons, result.detail)
    assert w.opened == [] and w.fed == [] and not [t for t in _tools(w.fake) if t.tool_box is not None]
    assert result.upgrades is None
    # The control: the cookie sent as itself fills the slots, and the sign-in and swap rows still take a bearer.
    assert run.account_slots(upgrade_profile(), copy.deepcopy(UPGRADE), 3000, {"accounts": [COOKIE_CUSTOMER]})["account.session_kind"] == "cookie"
    account = profile.load("web", "signin", catalog_profile="account")
    assert run.account_slots(account, copy.deepcopy(SIGNIN), 3000, {"accounts": [entry]})["account.session_kind"] == session["kind"]


def test_an_upgrade_call_names_no_owner_account():
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(upgrade_profile(), dict(copy.deepcopy(UPGRADE), owner_account="owner"), 3000,
                          {"accounts": [COOKIE_CUSTOMER, dict(COOKIE_CUSTOMER, id="owner", credential_ref="juice-owner")]})
    assert str(refused.value) == run.OWNER_NOT_SWAP


def test_an_upgrade_call_feeds_one_frame_and_files_its_upgrades(upgrade_world):
    w = upgrade_world
    result = w.run(w.upgrade())
    assert result.status == "done", (result.reasons, result.detail)
    (tool,) = [r for r in _tools(w.fake) if r.tool_box is not None]
    assert tool.key_stdin == frame(w.secret) and len(w.opened) == 1
    # The run loop names each record's target, as it does a sign-in's; the rest is the parser's record.
    assert [{k: v for k, v in r.items() if k != "target"} for r in result.upgrades] == parse.upgrade_v1(upgrade_line())
    assert {r["target"] for r in result.upgrades} == {"juice-shop.lab.test"}
    assert result.signins is None and result.swaps is None
    body = sealed.body(result.record)
    assert body["upgrades"] == result.upgrades and "signins" not in body and "swaps" not in body
    assert not {"findings", "candidates"} & set(body)
    assert all(not any(p.key) for p in w.opened)


@pytest.mark.parametrize("word, failed, cls", [("head_too_large", "tool_exit", failure.TOOL),
                                               ("not_cookie_session", "harness", failure.INFRA_FATAL)])
def test_an_upgrade_line_with_an_error_word_fails_the_call_in_the_sign_ins_words(upgrade_world, word, failed, cls):
    w = upgrade_world
    w.fake.answers["signin.upgrade"] = lambda r: upgrade_line(word)
    result = w.run(w.upgrade())
    sentence = {"head_too_large": "the target sent a WebSocket handshake reply head longer than the sign-in tool reads",
                "not_cookie_session": "the sign-in tool refused a session that is not a cookie sent as itself and made no connection"}[word]
    assert (result.status, result.reasons, result.failure_class) == ("failed", [sentence], cls), (result.reasons, result.detail)
    body = sealed.body(result.record)
    assert body["failure"] == failed and "upgrades" not in body and result.upgrades is None
    # Not retried: the tool ran once.
    assert len([t for t in _tools(w.fake) if t.tool_box is not None]) == 1


def test_an_upgrade_whose_output_holds_the_password_is_withheld(upgrade_world):
    w = upgrade_world
    w.fake.answers["signin.upgrade"] = lambda r: upgrade_line()[:-1] + b" " + w.password + b"\n"
    result = w.run(w.upgrade())
    assert result.status == "failed" and run.PASSWORD_IN_OUTPUT in result.reasons, result.reasons
    assert all(w.password not in stored for stored in w.stored) and result.upgrades is None


def test_an_upgrade_call_is_estimated_at_thirteen_requests():
    # One sign-in and twelve handshakes, four a round, as `knight plan --estimate` counts a job
    # (estimate._job): at least thirteen at the target, whatever the scheme, at the least paced as twelve gaps.
    prof = upgrade_profile()
    for scheme in ("http", "https"):
        inputs = dict(UPGRADE["inputs"], scheme=scheme)
        job = estimate._job({"rank": 1, "key": "k", "target": "juice-shop.lab.test", "inputs": inputs}, prof, prof.values(inputs), 1)
        assert (job["requests"], job["requests_bound"], job["seconds"]) == (13, "at_least", 12)


# --- Part 3 --------------------------- An invoke-atomic call takes the emulate slots from the signed scope and the
# image's allowlist alone, opens its account's credential as an ssh_key and nothing else, and its output is watched for
# the key in both of its forms. Each test here failed before the fix: account_slots filled sign-in slots for every row,
# and nothing opened a kind.

HOST_BODY = "AAAAC3NzaC1lZDI1NTE5AAAAIIfSGdurCfQpbyBd8gMEGw6KBSW4D4Oi7SV130t6w9gu"
ATOMIC_ACCOUNT = {"id": "atomic", "target": "emulate.lab.test", "role": "tester", "credential_ref": "lab-atomic",
                  "credential_kind": "ssh_key", "ssh_user": "atomic"}
EMULATE_SCOPE = {"accounts": [ATOMIC_ACCOUNT], "start_state": {"kind": "assumed_breach", "identities": ["atomic"]},
                 "emulation_hosts": [{"host": "emulate.lab.test", "addresses": ["172.31.9.5"], "ssh_ed25519": HOST_BODY}]}
EMULATE_CALL = {"engagement": ENGAGEMENT, "run_id": "e1", "lane": "emulate", "tool": "invoke-atomic", "profile": "run",
                "target": "emulate.lab.test", "account": "atomic", "egress_port": 22,
                "inputs": {"port": 22, "test": "T1082/cccb070c-df86-4216-a5bc-9fb60c74e27c"}}


def _atomic_prof():
    return profile.load("emulate", "invoke-atomic", catalog_profile="run")


def test_an_emulate_call_takes_its_slots_from_the_signed_scope_and_the_allowlist_alone():
    slots = run.account_slots(_atomic_prof(), copy.deepcopy(EMULATE_CALL), 22, copy.deepcopy(EMULATE_SCOPE))
    assert slots == {"emulate.ssh_host": HOST_BODY, "atomic.technique": "T1082",
                     "atomic.guid": "cccb070c-df86-4216-a5bc-9fb60c74e27c"}
    # The call may name the host by one of its entry's addresses.
    by_address = dict(copy.deepcopy(EMULATE_CALL), target="172.31.9.5")
    scope_doc = copy.deepcopy(EMULATE_SCOPE)
    scope_doc["accounts"][0]["target"] = "172.31.9.5"
    assert run.account_slots(_atomic_prof(), by_address, 22, scope_doc)["emulate.ssh_host"] == HOST_BODY


@pytest.mark.parametrize("change, words", [
    (lambda c, s: c.pop("account"), run.NO_ACCOUNT),
    (lambda c, s: c.update(account="nobody"), run.ACCOUNT_UNLISTED),
    (lambda c, s: s["accounts"][0].pop("credential_kind"), run.EMULATE_KIND),
    (lambda c, s: s["accounts"][0].update(credential_kind="password"), run.EMULATE_KIND),
    (lambda c, s: s.pop("start_state"), run.EMULATE_NOT_IDENTITY),
    (lambda c, s: s["start_state"].update(identities=["other"]), run.EMULATE_NOT_IDENTITY),
    (lambda c, s: s.pop("emulation_hosts"), run.EMULATE_NO_HOST),
    (lambda c, s: s["emulation_hosts"][0].update(host="other.lab.test", addresses=["172.31.9.6"]), run.EMULATE_NO_HOST),
    (lambda c, s: s["emulation_hosts"][0].update(ssh_ed25519=HOST_BODY[:-1]), run.EMULATE_NO_HOST),
    (lambda c, s: s["emulation_hosts"].append(dict(s["emulation_hosts"][0])), run.EMULATE_NO_HOST),
    (lambda c, s: c["inputs"].update(test="T1070/cccb070c-df86-4216-a5bc-9fb60c74e27c"), run.EMULATE_TEST_UNLISTED),
    (lambda c, s: c["inputs"].update(test="T1082/00000000-0000-0000-0000-000000000000"), run.EMULATE_TEST_UNLISTED),
    (lambda c, s: c["inputs"].pop("test"), run.EMULATE_TEST_UNLISTED),
])
def test_an_emulate_call_outside_the_signed_scope_or_the_allowlist_fills_no_slot(change, words):
    call, scope_doc = copy.deepcopy(EMULATE_CALL), copy.deepcopy(EMULATE_SCOPE)
    change(call, scope_doc)
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(_atomic_prof(), call, 22, scope_doc)
    assert str(refused.value) == words


def test_the_sign_in_profile_never_takes_the_emulate_slots_and_the_emulate_profile_never_the_sign_in_ones():
    signin_prof = profile.load("web", "signin", catalog_profile="account")
    slots = run.account_slots(signin_prof, copy.deepcopy(SIGNIN), 3000, {"accounts": [CUSTOMER]})
    assert not set(slots) & profile.EMULATE_SLOTS
    emulate = run.account_slots(_atomic_prof(), copy.deepcopy(EMULATE_CALL), 22, copy.deepcopy(EMULATE_SCOPE))
    assert not set(emulate) & profile.ACCOUNT_SLOTS


def test_open_password_opens_the_rows_kind_and_watches_an_ssh_key_in_both_forms(monkeypatch):
    pem = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
    frame = b"atomic:" + base64.urlsafe_b64encode(pem).rstrip(b"=")
    asked = []

    def resolve(engagement, account_id, verified_scope, kind=accounts.PASSWORD, **_):
        asked.append(kind)
        return broker.Credential("0123456789abcdef", bytearray(frame))

    monkeypatch.setattr(accounts, "resolve", resolve)
    import contextlib
    with contextlib.ExitStack() as kept:
        password, watch, unopened, decoded = run.open_password(dict(EMULATE_CALL), {}, kept, {}, accounts.SSH_KEY)
        assert unopened is None and asked == [accounts.SSH_KEY]
        assert bytes(watch) == frame.split(b":", 1)[1] and bytes(decoded) == pem
        # The tool holds the decoded key: an echo of it is a hit, whole or as a cut stream's tail.
        echoed = subprocess.CompletedProcess([], 0, stdout=b"log line\n" + pem, stderr=b"")
        assert run.token_in_output(decoded, echoed) == run.TOKEN_WHOLE and run.token_in_output(watch, echoed) is None
        cut = subprocess.CompletedProcess([], 137, stdout=b"log line\n" + pem[:20], stderr=b"")
        assert run.token_in_output(decoded, cut, cut=(True, False)) == run.TOKEN_TAIL
    assert decoded == bytearray(len(decoded)) and watch == bytearray(len(watch))
    with contextlib.ExitStack() as kept:
        _, _, _, none = run.open_password(dict(SIGNIN, account="customer"), {}, kept, {})
    assert none is None and asked[-1] == accounts.PASSWORD


# --- An emulate call's account route -------------------------------------------------------
# An emulate call through run.execute, on the fake backend: its account route opens an ssh_key alone, hands the frame
# to the tool, and withholds both streams when the tool echoes the key in the form it holds it, whole, line by line or
# as a cut tail, in the SSH key's own words. Each failed before the fix: no test drove an emulate call through execute,
# the decoded watch matched only the byte-exact key file, a tail hit hid a whole one, and the words said password.

from cryptography.hazmat.primitives import serialization as _ser  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed25519  # noqa: E402

EMULATE_HOST = "juice-shop.lab.test"
ATOMIC_ROW = (b'{"format":"knight-atomic-log/1","technique":"T1082","guid":"cccb070c-df86-4216-a5bc-9fb60c74e27c",'
              b'"started":"2026-12-05T18:13:41Z","stopped":"2026-12-05T18:13:41Z","exit_code":0,"process_id":32}\n')


@pytest.fixture
def emulate(tmp_path, home, monkeypatch):  # noqa: F811 (the fixture test_run defines)
    doc = accounts_doc(dict(ATOMIC_ACCOUNT, target=EMULATE_HOST))
    doc["scope"]["start_state"] = {"kind": "assumed_breach", "identities": ["atomic"]}
    doc["scope"]["emulation_hosts"] = [{"host": EMULATE_HOST, "addresses": ["10.20.0.5"], "ssh_ed25519": HOST_BODY}]
    path = tmp_path / "emulate.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "emulate.key", tmp_path / "emulate.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    signed = scope.verify(path, public)
    pem = _ed25519.Ed25519PrivateKey.generate().private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.OpenSSH, _ser.NoEncryption())
    secret = b"atomic:" + base64.urlsafe_b64encode(pem).rstrip(b"=")
    key_id = accounts.add(ENGAGEMENT, "atomic", bytearray(secret), signed, kind=accounts.SSH_KEY)
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={EMULATE_HOST: "10.20.0.5"}, rootless=True))
    w = SimpleNamespace(signed=signed, public=public, pem=pem, secret=secret, key_id=key_id, fake=fake, kinds=[], stored=[])
    real_resolve, real_store = accounts.resolve, run.store_evidence

    def resolve(*a, **k):
        w.kinds.append(k.get("kind"))
        return real_resolve(*a, **k)

    def stored(engagement, data):
        w.stored.append(bytes(data))
        return real_store(engagement, data)

    monkeypatch.setattr(accounts, "resolve", resolve)
    monkeypatch.setattr(run, "store_evidence", stored)
    call = dict(copy.deepcopy(EMULATE_CALL), target=EMULATE_HOST)
    w.run = lambda: run.execute(copy.deepcopy(call), signed, public)
    return w


def test_an_emulate_call_opens_its_ssh_key_alone_and_hands_the_tool_its_frame(emulate):
    emulate.fake.answers["invoke-atomic.run"] = lambda r: ATOMIC_ROW
    result = emulate.run()
    assert emulate.kinds == [accounts.SSH_KEY]
    (tool,) = [r for r in _tools(emulate.fake) if r.tool_box is not None]
    assert tool.key_stdin == frame(emulate.secret)
    argv = tool.argv
    assert argv[argv.index("-HostPublic") + 1] == HOST_BODY and argv[argv.index("-HostName") + 1] == "10.20.0.5"
    assert argv[argv.index("-TestGuid") + 1] == "cccb070c-df86-4216-a5bc-9fb60c74e27c"
    assert result.status == "done", (result.status, result.reasons, result.detail)


# One run profile runs every allowlisted test, so a call's ATT&CK ids
# are its test's technique, never the profile's T1082; else the Joust, the Navigator layer and the activity log credit a
# T1087.001 step to T1082 and its own technique gets no step.
T1087_TEST = "T1087.001/f8aab3dd-5990-4bf8-b8ab-2226c951696f"
T1087_ROW = ATOMIC_ROW.replace(b'"T1082"', b'"T1087.001"').replace(b"cccb070c-df86-4216-a5bc-9fb60c74e27c",
                                                                b"f8aab3dd-5990-4bf8-b8ab-2226c951696f")


@pytest.mark.parametrize(("test", "row", "ids"), [(T1087_TEST, T1087_ROW, ["T1087.001"]),
                                                  (EMULATE_CALL["inputs"]["test"], ATOMIC_ROW, ["T1082"])],
                         ids=["T1087.001", "T1082"])
def test_an_emulate_calls_attack_ids_are_its_tests_own_technique(emulate, test, row, ids):
    emulate.fake.answers["invoke-atomic.run"] = lambda r: row
    call = dict(copy.deepcopy(EMULATE_CALL), target=EMULATE_HOST, inputs={"port": 22, "test": test})
    result = run.execute(call, emulate.signed, emulate.public)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    (entry,) = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"]["record"] == result.record.name]
    assert entry["attack_ids"] == json.loads(sealed.text(result.record))["attack_ids"] == ids


@pytest.mark.parametrize("echo", [
    lambda pem: ATOMIC_ROW + pem,
    lambda pem: ATOMIC_ROW + pem.replace(b"\n", b"\r\n"),
    lambda pem: ATOMIC_ROW + pem.rstrip(b"\n"),
    lambda pem: ATOMIC_ROW + pem.split(b"\n")[3] + b"\n",
], ids=["whole", "crlf", "no-final-line-feed", "one-body-line"])
def test_an_emulate_call_whose_tool_echoes_its_key_keeps_neither_stream(emulate, echo):
    emulate.fake.answers["invoke-atomic.run"] = lambda r: echo(emulate.pem)
    result = emulate.run()
    assert result.status == "failed" and run.SSH_KEY_IN_OUTPUT in result.reasons, (result.status, result.reasons)
    assert run.PASSWORD_IN_OUTPUT not in result.reasons
    # Neither stream is stored or hashed into the record, and the sealed record and the chain hold no line of the key.
    # Before the whole-branch read this looked for the key in the reasons alone, which are fixed sentences.
    _keeps_nothing_of_the_key(emulate, result)


def _keeps_nothing_of_the_key(emulate, result):
    assert emulate.stored == [] and result.evidence_sha256 is None
    body = sealed.body(result.record)
    assert not {"evidence_sha256", "stderr_sha256"} & {k for k, v in body.items() if v is not None}, body
    kept = sealed.text(result.record).encode() + audit.chain_path(ENGAGEMENT).read_bytes()
    lines = [line for line in emulate.pem.split(b"\n")[2:] if len(line) >= run.KEY_LINE_MIN and not line.startswith(b"-----")]
    assert lines and all(line not in kept for line in [*lines, emulate.secret.split(b":", 1)[1]])


def test_an_emulate_call_whose_output_holds_no_key_stores_it(emulate):
    # The control: the same spies see the stream of a call that echoes nothing of its key.
    emulate.fake.answers["invoke-atomic.run"] = lambda r: ATOMIC_ROW
    result = emulate.run()
    assert result.status == "done" and emulate.stored == [ATOMIC_ROW] and result.evidence_sha256 is not None, (result.reasons, emulate.stored)


def test_an_emulate_call_cut_in_its_key_is_a_tail_in_the_keys_own_words(emulate):
    emulate.fake.answers["invoke-atomic.run"] = lambda r: (137, ATOMIC_ROW + emulate.pem[:20], b"")
    result = emulate.run()
    assert run.SSH_KEY_TAIL_IN_OUTPUT in result.reasons, (result.status, result.reasons)
    assert run.PASSWORD_TAIL_IN_OUTPUT not in result.reasons
    _keeps_nothing_of_the_key(emulate, result)


# Run.ps1 exits 6 when the test's own cleanup is not shown to have worked, after a test that ran and
# after one that failed. The reason said "tool exited with 6" alone, which tells nobody the host still holds a change.
def test_an_emulate_call_whose_cleanup_failed_says_the_host_may_still_be_changed(emulate):
    emulate.fake.answers["invoke-atomic.run"] = lambda r: (6, ATOMIC_ROW, b"invoke-atomic: the cleanup failed\n")
    result = emulate.run()
    assert (result.status, result.exit_code) == ("failed", 6)
    assert result.reasons == ["tool exited with 6 (the Atomic test's cleanup is not shown to have worked, so what the test "
                              "changed may still be on the host)"]
    assert sealed.body(result.record)["failure"] == "tool_exit" and result.failure_class == failure.TOOL


def test_an_exit_code_s_words_are_its_own_tool_s_and_give_way_to_a_kill_s():
    plain = run._exit_reason(6, None, {}, None, {})
    assert plain == ("tool exited with 6", "tool_exit") == run._exit_reason(6, None, {}, None, {}, tool="nmap")
    for code, words in ((3, "nothing reached the emulation host"), (4, "the Atomic test did not run"), (5, "its cleanup says it worked")):
        # Each was a number alone before.
        said, failed = run._exit_reason(code, None, {}, None, {}, tool="invoke-atomic")
        assert said.startswith(f"tool exited with {code} (") and words in said and failed == "tool_exit"
        assert run._exit_reason(code, None, {}, None, {}, tool="nmap") == (f"tool exited with {code}", "tool_exit")
    assert run._exit_reason(1, None, {}, None, {}, tool="invoke-atomic") == ("tool exited with 1", "tool_exit")
    for code, words in ((7, "may still be running on the host"), (8, "the Atomic test did not run")):
        # Neither exit was there before: a test past its time ended in 5 and another host key in 4, each a number alone.
        said, failed = run._exit_reason(code, None, {}, None, {}, tool="invoke-atomic")
        assert said.startswith(f"tool exited with {code} (") and words in said and failed == "tool_exit"
        assert run._exit_reason(code, None, {}, None, {}, tool="nmap") == (f"tool exited with {code}", "tool_exit")
    said, failed = run._exit_reason(6, None, {}, None, {}, tool="invoke-atomic")
    assert said.startswith("tool exited with 6 (the Atomic test's cleanup") and failed == "tool_exit"
    # A code whose container was killed keeps the kill's words, whatever tool it was.
    killed = run._exit_reason(137, None, {}, None, {})
    assert run._exit_reason(137, None, {}, None, {}, tool="invoke-atomic") == killed and "killed" in killed[0]


# --- a test that never ran is never scored --------------------------------------------
# Failed before: every one of these calls failed with class `tool`, which the Joust read as "the tool ran", so a call
# whose session never opened was a judged step of T1082, and with no alert its verdict said the defender missed it.
def _row(**changes) -> bytes:
    return json.dumps({**json.loads(ATOMIC_ROW), **changes}, separators=(",", ":")).encode() + b"\n"


OTHER_GUID = "31dad7ad-2286-4c02-ae92-274418c85fec"
NOT_SCORED = {
    "3 refused": ((3, b"", b"invoke-atomic: refused: key frame\n"), False),
    "4 no session": ((4, b"", b"invoke-atomic: the SSH session could not be opened\n"), False),
    "5 no row": ((5, b"", b"invoke-atomic: the test failed\n"), None),
    "5 no exit code": ((5, _row(exit_code=None, process_id=None), b""), None),
    "5 another test": ((5, _row(guid=OTHER_GUID), b""), None),
    "5 two rows": ((5, ATOMIC_ROW + ATOMIC_ROW, b""), None),
    "5 no log": ((5, b"not a row", b""), None),
    "5 the shell found no command": ((5, _row(exit_code=127), b""), None),
    "6 no row": ((6, b"", b"invoke-atomic: the cleanup failed\n"), None),
    "4 with a row": ((4, ATOMIC_ROW, b""), None),
    "1 no row": ((1, b"", b""), None),
}
SCORED = {
    "5 the command exited 1": (5, _row(exit_code=1), b"invoke-atomic: the test did not run or its command exited non-zero\n"),
    "6 the cleanup failed": (6, ATOMIC_ROW, b"invoke-atomic: the cleanup failed\n"),
}


def _call_entry() -> dict:
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


@pytest.mark.parametrize("case", sorted(NOT_SCORED))
def test_an_emulate_call_whose_test_is_not_shown_to_have_run_is_no_step(emulate, case):
    answer, said = NOT_SCORED[case]
    emulate.fake.answers["invoke-atomic.run"] = lambda r: answer
    result = emulate.run()
    call = _call_entry()
    # The call fails as it did: the log changes neither its reason nor its class.
    assert (result.status, result.failure_class) == ("failed", failure.TOOL) and result.reasons[0].startswith(f"tool exited with {answer[0]}")
    for held in (call["data"], sealed.body(result.record)):
        assert held.get("test_ran") is said and ("test_ran" in held) == (said is not None), held
    judged, unjudged = joust.steps(audit.entries(ENGAGEMENT))
    assert judged == [] and [(row["call_entry"], row["reason"]) for row in unjudged] == [
        (call["seq"], joust.TEST_NEVER_RAN if said is False else joust.TEST_NOT_SHOWN)]


@pytest.mark.parametrize("case", sorted(SCORED))
def test_an_emulate_call_that_failed_after_its_test_ran_is_still_a_step(emulate, case):
    emulate.fake.answers["invoke-atomic.run"] = lambda r: SCORED[case]
    result = emulate.run()
    call = _call_entry()
    assert result.status == "failed" and call["data"]["test_ran"] is True and sealed.body(result.record)["test_ran"] is True
    judged, unjudged = joust.steps(audit.entries(ENGAGEMENT))
    assert [step["call_entry"] for step in judged] == [call["seq"]] and unjudged == []


def test_a_done_emulate_call_is_a_step_and_its_entry_keeps_its_shape(emulate):
    # The control: a done call holds its row, so it needs no word of its own.
    emulate.fake.answers["invoke-atomic.run"] = lambda r: ATOMIC_ROW
    result = emulate.run()
    call = _call_entry()
    assert result.status == "done" and "test_ran" not in call["data"] and "test_ran" not in sealed.body(result.record)
    judged, unjudged = joust.steps(audit.entries(ENGAGEMENT))
    assert [step["call_entry"] for step in judged] == [call["seq"]] and unjudged == []


def test_a_sandbox_that_fails_on_a_failed_calls_log_shows_nothing_and_keeps_the_calls_reason(emulate, monkeypatch):
    def broken(entry, output):
        raise run.sandbox.SandboxError("the child did not start")

    emulate.fake.answers["invoke-atomic.run"] = lambda r: SCORED["5 the command exited 1"]
    monkeypatch.setattr(run.sandbox, "parse", broken)
    result = emulate.run()
    assert (result.status, result.reasons, result.failure_class) == ("failed", ["tool exited with 5" + run.TOOL_EXIT_WORDS[("invoke-atomic", 5)]], failure.TOOL)
    assert "test_ran" not in _call_entry()["data"]
    assert _reasons() == [joust.TEST_NOT_SHOWN]


def test_a_parser_its_sandbox_stopped_on_a_failed_calls_log_is_named_in_the_run_record_alone(emulate, monkeypatch):
    """The host under test wrote that log. Failed before: it read as any log that could not be read."""
    def denied(entry, output):
        raise run.sandbox.SandboxViolation("the parser reached for the network")

    emulate.fake.answers["invoke-atomic.run"] = lambda r: SCORED["5 the command exited 1"]
    monkeypatch.setattr(run.sandbox, "parse", denied)
    result = emulate.run()
    assert (result.status, result.reasons, result.failure_class) == ("failed", ["tool exited with 5" + run.TOOL_EXIT_WORDS[("invoke-atomic", 5)]], failure.TOOL)
    data = _call_entry()["data"]
    assert records.open(ENGAGEMENT).read_record(data)["test_log"] == "sandbox_violation"
    assert not {"test_log", "test_ran"} & set(data) and _reasons() == [joust.TEST_NOT_SHOWN]


def _reasons() -> list[str]:
    judged, unjudged = joust.steps(audit.entries(ENGAGEMENT))
    assert judged == []
    return [row["reason"] for row in unjudged]


def test_an_emulate_call_that_exited_0_and_whose_log_could_not_be_read_is_no_step(emulate, monkeypatch):
    # Failed before: the parse that broke on Knight's side is a class only a started tool gives, so the call was judged
    # with no row to show for its test.
    def broken(entry, output, **_):
        raise run.sandbox.SandboxError("the child did not start")

    emulate.fake.answers["invoke-atomic.run"] = lambda r: ATOMIC_ROW
    monkeypatch.setattr(run.sandbox, "parse", broken)
    assert (emulate.run().failure_class, _reasons()) == (failure.INFRA_FATAL, [joust.TEST_NOT_SHOWN])


def test_an_emulate_call_whose_output_was_withheld_for_its_key_is_no_step(emulate):
    # Its row may be in that output, and nothing of it is read.
    emulate.fake.answers["invoke-atomic.run"] = lambda r: (5, _row(exit_code=1) + emulate.pem, b"")
    result = emulate.run()
    assert run.SSH_KEY_IN_OUTPUT in result.reasons and "test_ran" not in _call_entry()["data"]
    assert _reasons() == [joust.TEST_NOT_SHOWN]


def test_a_memory_kill_after_the_whole_row_was_printed_is_a_step(emulate):
    # The row stands whatever ended the container after it.
    emulate.fake.answers["invoke-atomic.run"] = lambda r: (137, ATOMIC_ROW, b"")
    emulate.fake.memory = lambda r, code: container.MemoryRecord(not r.resolving)
    assert emulate.run().status == "failed" and _call_entry()["data"]["test_ran"] is True
    assert len(joust.steps(audit.entries(ENGAGEMENT))[0]) == 1


@pytest.mark.parametrize("sees", ["nothing", "the session"])
def test_no_verdict_is_written_for_an_emulate_call_whose_session_never_opened(emulate, sees):
    # A sensor that watched the host right through: with no alert of the call's own it read `invisible`, and with one
    # for the connection the host accepted before it refused the key, as the lab's port 22 rule gives, `alerted`.
    emulate.fake.answers["invoke-atomic.run"] = lambda r: NOT_SCORED["4 no session"][0]
    emulate.run()
    call = _call_entry()["data"]
    [start] = [e for e in audit.entries(ENGAGEMENT) if e["seq"] == call["start_entry"]]
    end = _call_entry()["time"]

    def alert(at, source):
        return {"time": at, "priority": "Warning", "rule": "a connection", "source_ip": source, "dest_ip": call["resolved_address"]}

    # The first and last alerts name the call's source address, so the pull is not refused as blind; both lie outside
    # the window, which begins after the first and ends before the last.
    first, last = "2020-01-01T00:00:00.000000Z", audit._now()
    assert first < start["time"] <= end <= last
    alerts = [alert(first, call["source_address"]), alert(last, call["source_address"])]
    if sees == "the session":
        alerts.insert(1, alert(start["time"], call["source_address"]))
    written, unjudged, _pull = joust.ingest(ENGAGEMENT, alerts, "Warning", "a" * 64, "5" * 64)
    assert written == [] and [row["reason"] for row in unjudged] == [joust.TEST_NEVER_RAN]
    assert [e for e in audit.entries(ENGAGEMENT) if e["kind"] == joust.VERDICT] == []


def test_the_exits_read_as_never_started_are_the_ones_the_image_gives_before_the_test():
    """run.ATOMIC_NOT_STARTED against containers/invoke-atomic/run.ps1's own text: before the test is called the script ends with 3,
    4 or 8 alone, after it with none of them, and it prints its log after all three, so none comes with output."""
    script = (run.gate.repo_root() / "containers/invoke-atomic" / "run.ps1").read_text(encoding="utf-8")
    code = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    head, tail = code.split("Invoke-AtomicTest $Technique", 1)
    exits = {int(word) for word in re.findall(r"\bexit ([0-9]+)", head)}
    assert exits == set(run.ATOMIC_NOT_STARTED) == {3, 4, 8}
    assert not re.findall(r"\bexit [0-9]|Stop-Refused", tail) and tail.count("$Out.Write(") == 1
    assert "$Out.Write" not in head and code.count("[Console]::Out") == 1 and "[Console]::Out" not in tail
    # Each code the script sets once the test may have started is one the harness knows.
    assert {int(word) for word in re.findall(r"\$Code = ([0-9])", tail)} | {0} == set(run.ATOMIC_ENDED) == {0, 5, 6, 7}


@pytest.mark.parametrize(("data", "ran"), [
    ({"lane": "scout", "status": "failed"}, True),
    ({"lane": "emulate", "status": "done"}, True),
    ({"lane": "emulate", "status": "failed", "test_ran": True}, True),
    ({"lane": "emulate", "status": "failed", "test_ran": False}, False),
    ({"lane": "emulate", "status": "failed"}, None),
    ({"lane": "emulate", "status": "failed", "test_ran": "true"}, None),
    ({"lane": "emulate", "status": "failed", "test_ran": 1}, None),
], ids=["another lane", "done", "said true", "said false", "says nothing", "a word", "a number"])
def test_only_a_plain_true_says_a_failed_emulate_calls_test_ran(data, ran):
    assert joust._test_ran(data) is ran


def test_a_whole_key_wins_over_a_tail_of_its_stored_form():
    pem = _ed25519.Ed25519PrivateKey.generate().private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.OpenSSH, _ser.NoEncryption())
    stored = bytearray(base64.urlsafe_b64encode(pem).rstrip(b"="))
    proc = subprocess.CompletedProcess([], 137, stdout=b"row\n" + bytes(stored[:12]), stderr=pem)
    assert run.token_in_output(stored, proc, cut=(True, True)) == run.TOKEN_TAIL
    assert run.ssh_key_hit(bytearray(pem), proc, (True, True)) == run.TOKEN_WHOLE
    # The first body line is the same for every unencrypted Ed25519 key, so it alone is no hit.
    first = subprocess.CompletedProcess([], 0, stdout=pem.split(b"\n")[1], stderr=b"")
    assert run.ssh_key_hit(bytearray(pem), first, (False, False)) is None


def test_an_ssh_key_that_does_not_decode_is_refused_before_the_call_runs(monkeypatch):
    monkeypatch.setattr(accounts, "resolve", lambda *a, **k: broker.Credential("0123456789abcdef", bytearray(b"atomic:A")))
    import contextlib
    with contextlib.ExitStack() as kept:
        password, watch, unopened, decoded = run.open_password(dict(EMULATE_CALL), {}, kept, {}, accounts.SSH_KEY)
    assert (password, watch, decoded) == (None, None, None)
    assert unopened == ([run.EMULATE_KEY_UNREAD], failure.POLICY)


def test_leak_words_name_the_credential_the_route_opened():
    assert run.leak_words(run.TOKEN_WHOLE, accounts.SSH_KEY) == run.SSH_KEY_IN_OUTPUT
    assert run.leak_words(run.TOKEN_TAIL, accounts.SSH_KEY) == run.SSH_KEY_TAIL_IN_OUTPUT
    assert run.leak_words(run.TOKEN_WHOLE, accounts.PASSWORD) == run.PASSWORD_IN_OUTPUT
    assert run.leak_words(run.TOKEN_TAIL, accounts.PASSWORD) == run.PASSWORD_TAIL_IN_OUTPUT
    assert run.leak_words(run.TOKEN_WHOLE, None) == run.KEY_IN_OUTPUT
    assert run.leak_words(run.TOKEN_TAIL, None) == run.KEY_TAIL_IN_OUTPUT


@pytest.mark.parametrize("slot", sorted(profile.ACCOUNT_SLOTS | profile.EMULATE_SLOTS))
def test_an_account_or_emulate_slot_left_unfilled_stops_the_call(slot):
    assert run.unfilled_slot_reason(["x", "{" + slot + "}"], {}, {}, {}) == run.ACCOUNT_SLOT_UNFILLED
    assert run.unfilled_slot_reason(["x", "filled"], {}, {}, {}) is None


# --- survivors of a mutation run pinned --------------------------------------------------------------------
# Each of these survived the run: no test gave the case it holds.

def test_an_emulate_call_whose_account_is_empty_text_is_refused_as_naming_no_account():
    # run.py:3086: an empty account is named as no account, never looked up.
    call = dict(copy.deepcopy(EMULATE_CALL), account="")
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(_atomic_prof(), call, 22, copy.deepcopy(EMULATE_SCOPE))
    assert str(refused.value) == run.NO_ACCOUNT


@pytest.mark.parametrize("allowlist", [None, "format: knight-atomic-allowlist/2\ntests:\n  - {technique: T1082, guid: cccb070c-df86-4216-a5bc-9fb60c74e27c}\n"],
                         ids=["unreadable", "another format"])
def test_an_emulate_call_whose_allowlist_cannot_be_read_as_its_format_fills_no_slot(tmp_path, monkeypatch, allowlist):
    # run.py:3108 and 3109: an allowlist that cannot be read, or that is not of its format, lists no test.
    (tmp_path / "containers/invoke-atomic").mkdir(parents=True)
    if allowlist is not None:
        (tmp_path / "containers/invoke-atomic" / "allowlist.yaml").write_text(allowlist, encoding="utf-8")
    monkeypatch.setattr(run.gate, "repo_root", lambda: tmp_path)
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(_atomic_prof(), copy.deepcopy(EMULATE_CALL), 22, copy.deepcopy(EMULATE_SCOPE))
    assert str(refused.value) == run.EMULATE_TEST_UNLISTED


def test_the_emulation_host_lookup_finds_none_for_a_target_off_its_form_and_skips_an_entry_that_is_no_map():
    # run.py:3122 and 3126.
    hosts = copy.deepcopy(EMULATE_SCOPE["emulation_hosts"])
    assert run._emulation_host_body("émulate.lab.test", hosts) is None
    assert run._emulation_host_body("emulate.lab.test", ["not an entry", *hosts]) == HOST_BODY


@pytest.mark.parametrize("fault, words, kind", [
    (accounts.AccountError("the account names no handle"), "the account names no handle", failure.POLICY),
    (audit.LockTimeout("the key store lock was held"), "the key store lock was held", failure.INFRA_TRANSIENT),
], ids=["account", "lock"])
def test_an_ssh_key_that_cannot_be_opened_refuses_the_call_in_its_own_words(monkeypatch, fault, words, kind):
    # run.py:3338 and 3340: open_password hands back the refusal and its class, and opens nothing.
    def resolve(engagement, account_id, verified_scope, kind=accounts.PASSWORD, **_):
        raise fault

    monkeypatch.setattr(accounts, "resolve", resolve)
    import contextlib
    with contextlib.ExitStack() as kept:
        assert run.open_password(dict(EMULATE_CALL), {}, kept, {}, accounts.SSH_KEY) == (None, None, ([words], kind), None)


# --- The key path's two lines, pinned -----------------------------------------------------------------
# run.py:3371: ssh_key_hit splits the key text at each line feed and keeps the part after the last one too. Every
# shape of key text that reaches that loop is here: a whole PEM, one with no final line feed, one with carriage return and line feed line ends,
# and one with data after its last line feed (no closing line). An echo of any one body line after the first is a whole hit.
@pytest.mark.parametrize("shape", [
    lambda pem: pem,
    lambda pem: pem.rstrip(b"\n"),
    lambda pem: pem.replace(b"\n", b"\r\n"),
    lambda pem: pem[: pem.rindex(b"\n-----END")],
], ids=["pem", "no final line feed", "crlf", "data after the last line feed"])
def test_an_echo_of_any_body_line_of_the_key_text_is_a_whole_hit_whatever_its_shape(shape):
    pem = _ed25519.Ed25519PrivateKey.generate().private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.OpenSSH, _ser.NoEncryption())
    text = shape(pem)
    body = [s for s in text.split(b"\n") if not s.startswith(b"-----")][1:]
    lines = [s for s in body if len(s) >= run.KEY_LINE_MIN]
    assert lines, text
    for line in lines:
        proc = subprocess.CompletedProcess([], 0, stdout=b"row\n" + line + b"\n", stderr=b"")
        assert run.ssh_key_hit(bytearray(text), proc, (False, False)) == run.TOKEN_WHOLE, line


# A key sealed with carriage return and line feed line ends holds the return in each line's
# span, so a tool that prints the line with a line feed alone, or a JSON row that holds it, was no hit. The return is no
# part of the line searched for. Failed before the fix wherever the tool did not end the line with a return of its own.
# A pasted key's trailing spaces and tabs are read the same way, since the loader takes such a key too.
@pytest.mark.parametrize("end", [b"\r\n", b" \n", b"\t\n", b" \t\r\n"], ids=["return", "space", "tab", "all three"])
@pytest.mark.parametrize("after", [b"\n", b"\r\n", b"", b'"}'], ids=["line feed", "both", "end of output", "inside a row"])
def test_a_line_of_a_key_stored_with_white_space_at_its_line_ends_is_a_whole_hit_however_the_tool_ends_it(end, after):
    pem = _ed25519.Ed25519PrivateKey.generate().private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.OpenSSH, _ser.NoEncryption())
    body = [s for s in pem.split(b"\n") if s and not s.startswith(b"-----")]
    lines = [s for s in body[1:] if len(s) >= run.KEY_LINE_MIN]
    assert lines, pem
    stored = pem.replace(b"\n", end)
    for line in lines:
        proc = subprocess.CompletedProcess([], 0, stdout=b"row\n" + line + after, stderr=b"")
        assert run.ssh_key_hit(bytearray(stored), proc, (False, False)) == run.TOKEN_WHOLE, line
    # The first body line, the same for every such key, is still no hit, its return dropped or not.
    first = subprocess.CompletedProcess([], 0, stdout=body[0] + after, stderr=b"")
    assert run.ssh_key_hit(bytearray(stored), first, (False, False)) is None


# A stream cut inside the key's second secret line holds no whole line, and its tail was
# asked of the stored bytes alone, so a tool that ends its lines another way than the stored key kept part of the key.
# Failed before: the pairs whose two line ends differ were no hit at all, and the two that agree made no copy to zero.
@pytest.mark.parametrize("stored_end", [b"\n", b"\r\n", b" \n"], ids=["stored-lf", "stored-crlf", "stored-space"])
@pytest.mark.parametrize("told_end", [b"\n", b"\r\n"], ids=["told-lf", "told-crlf"])
def test_a_stream_cut_inside_the_key_is_a_tail_whatever_ends_its_lines(monkeypatch, stored_end, told_end):
    pem = _ed25519.Ed25519PrivateKey.generate().private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.OpenSSH, _ser.NoEncryption())
    head = pem.split(b"\n")[:3]
    # The header, the first body line, which every such key shares, and half of the next.
    told = told_end.join([head[0], head[1], head[2][:40]])
    zeroed = []
    real = run.zero_token
    monkeypatch.setattr(run, "zero_token", lambda buffer: (real(buffer), zeroed.append(buffer))[0])
    stored = bytearray(pem.replace(b"\n", stored_end))
    kept = bytes(stored)
    cut = subprocess.CompletedProcess([], 137, stdout=b"row\n" + told, stderr=b"")
    assert run.ssh_key_hit(stored, cut, (True, True)) == run.TOKEN_TAIL
    # A stream written whole that ends so is chance, as token_in_output reads one.
    assert run.ssh_key_hit(stored, cut, (False, False)) is None
    # The copies made for the search are zero, and the key itself is left for its caller to zero.
    assert zeroed and all(not any(buffer) for buffer in zeroed) and bytes(stored) == kept


# run.py:5397: once the output is checked for the key, the decoded key is zeroed there, before execute's stack closes
# (where it is zeroed again): the record is written with the buffer already zero.
def test_the_decoded_key_is_zero_by_the_time_the_record_is_written(emulate, monkeypatch):
    held = []
    real_into = accounts.b64url_into

    def into(view):
        out = real_into(view)
        held.append(out)
        return out

    monkeypatch.setattr(accounts, "b64url_into", into)
    seen = []
    real_write = run.write_record

    def write(result, *args, **kwargs):
        seen.append([bytes(buf) for buf in held])
        return real_write(result, *args, **kwargs)

    monkeypatch.setattr(run, "write_record", write)
    emulate.fake.answers["invoke-atomic.run"] = lambda r: ATOMIC_ROW
    result = emulate.run()
    assert result.status == "done", (result.status, result.reasons)
    (last,) = seen[-1:]
    assert len(held) == 1 and last and all(len(buf) and not any(buf) for buf in last), last


# --- one emulate call held to the real gate -----------------------------------------------------
# The emulate fixture's gate says yes to everything, so no test held one emulate call to the real gate, its own
# signed approval and the run loop together. The host is written by its address: the run loop asks the gate about a call
# before it looks its name up, and the gate refuses an emulate call to a name with no resolved address.
EMULATE_ADDRESS = "172.18.0.2"


@pytest.fixture
def gated_emulate(tmp_path, home, monkeypatch):  # noqa: F811 (the fixture test_run defines)
    """Two SSH key accounts on one emulation host written by its address, both keys sealed, and the real gate."""
    other = dict(ATOMIC_ACCOUNT, id="other", target=EMULATE_ADDRESS, credential_ref="lab-other")
    doc = accounts_doc(dict(ATOMIC_ACCOUNT, target=EMULATE_ADDRESS), other)
    doc["scope"].update({
        "authorization": {"mode": "self_owned", "owner_statement": "I own and operate every target in this lab.",
                          "owned": [{"range": EMULATE_ADDRESS, "statement": "The lab's emulation host, on the lab's own network."}]},
        "targets": [EMULATE_ADDRESS], "knowledge": {"level": "gray_box", "provided": ["accounts"]},
        "start_state": {"kind": "assumed_breach", "identities": ["atomic", "other"]},
        "emulation_hosts": [{"host": EMULATE_ADDRESS, "ssh_ed25519": HOST_BODY}]})
    path = tmp_path / "gated.yaml"
    path.write_text(yaml.safe_dump(doc))
    key, public = tmp_path / "gated.key", tmp_path / "gated.pub"
    scope.generate_key(key, public)
    scope.sign(path, key)
    signed = scope.verify(path, public)
    for account in ("atomic", "other"):
        pem = _ed25519.Ed25519PrivateKey.generate().private_bytes(_ser.Encoding.PEM, _ser.PrivateFormat.OpenSSH, _ser.NoEncryption())
        accounts.add(ENGAGEMENT, account, bytearray(b"atomic:" + base64.urlsafe_b64encode(pem).rstrip(b"=")), signed, kind=accounts.SSH_KEY)
    # The address is one of the lab network's, as the emulate lab profile's host is.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(rootless=True, subnets=["172.18.0.0/16"]))
    fake.answers["invoke-atomic.run"] = lambda r: ATOMIC_ROW
    w = SimpleNamespace(signed=signed, public=public, fake=fake, key=key, opened=[])
    real_resolve = accounts.resolve

    def resolve(engagement, account_id, *a, **k):
        w.opened.append(account_id)
        return real_resolve(engagement, account_id, *a, **k)

    monkeypatch.setattr(accounts, "resolve", resolve)
    w.call = lambda **change: dict(copy.deepcopy(EMULATE_CALL), target=EMULATE_ADDRESS, **change)

    def approve(call):
        dry = run.execute(copy.deepcopy(call), signed, public, dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        return approval.sign(dry.call, signed["operator"], key)

    w.approve = approve
    w.run = lambda call, signed_for=None: run.execute(copy.deepcopy(call), signed, public, approval_doc=signed_for)
    w.ran = lambda: [t for t in _tools(fake) if t.tool_box is not None]
    return w


@needs_opa
def test_the_real_gate_refuses_an_unsigned_emulate_call_and_opens_no_key(gated_emulate):
    w = gated_emulate
    refused = w.run(w.call())
    assert refused.status == "refused" and refused.gate_refused, (refused.status, refused.reasons)
    assert any("signs in as a test account" in r and "needs a signed approval" in r for r in refused.reasons), refused.reasons
    assert w.opened == [] and w.ran() == []


@needs_opa
def test_an_emulate_call_runs_on_its_own_signed_approval_once(gated_emulate):
    w = gated_emulate
    signed_for = w.approve(w.call())
    result = w.run(w.call(), signed_for)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert w.opened == ["atomic"] and len(w.ran()) == 1
    # The approval is spent by the call it signed.
    again = w.run(w.call(), signed_for)
    assert again.status == "refused" and any("already" in r for r in again.reasons), again.reasons
    assert w.opened == ["atomic"] and len(w.ran()) == 1


@needs_opa
def test_an_approval_for_another_account_or_another_test_runs_no_emulate_call(gated_emulate):
    w = gated_emulate
    refused = w.run(w.call(), w.approve(w.call(account="other")))
    assert refused.status == "refused", refused.reasons
    assert any("approval account is not the one the call names" in r for r in refused.reasons), refused.reasons
    # The allowlist holds one test, so an approval for another is one whose argument hash is another's.
    dry = run.execute(w.call(), w.signed, w.public, dry_run=True)
    elsewhere = approval.sign(dict(dry.call, args_sha256="b" * 64), w.signed["operator"], w.key)
    refused = w.run(w.call(), elsewhere)
    assert refused.status == "refused" and any("approval args_sha256" in r for r in refused.reasons), refused.reasons
    assert w.opened == [] and w.ran() == []


@needs_opa
def test_an_emulate_call_to_a_host_written_as_a_name_is_refused_at_the_gate_before_its_lookup(emulate, monkeypatch):
    # The emulate fixture's host is a name whose entry lists the address the lookup would find. The gate is asked before
    # the lookup, and a name with no resolved address is refused there, so no container starts and no key opens
    # (known-gaps.md, "An emulation host written as a name does not plan or run").
    monkeypatch.setattr(run.gate, "ask", REAL_ASK)
    refused = emulate.run()
    assert refused.status == "refused" and refused.gate_refused, (refused.status, refused.reasons)
    assert any("the call carries no resolved address" in r for r in refused.reasons), refused.reasons
    assert emulate.kinds == [] and _tools(emulate.fake) == []


# rb1 M2: the run loop hands accounts.resolve the kind it opens for every account call, so a stand-in that takes none
# ends the call in a TypeError. tests/live/test_websocket_live.py's did, which no unit test showed, since that file
# skips without the lab. Each stand-in the tests set is read here. Failed before for that file alone.
def _stand_ins(path):
    """Each function a test file sets as accounts.resolve that the file writes itself, with the line that sets it."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    defs = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    for call in ast.walk(tree):
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute) and call.func.attr == "setattr" and len(call.args) == 3
                and ast.unparse(call.args[0]) == "accounts" and ast.unparse(call.args[1]) == "'resolve'"):
            continue
        given = call.args[2]
        if isinstance(given, ast.Lambda):
            yield call.lineno, given.args
        elif isinstance(given, ast.Name):
            # The nearest definition of that name above the line that sets it.
            above = [d for d in defs if d.name == given.id and d.lineno < call.lineno]
            assert above, (path.name, call.lineno, given.id)
            yield call.lineno, max(above, key=lambda d: d.lineno).args


def test_every_stand_in_for_accounts_resolve_takes_the_kind_the_run_loop_hands_it():
    tests = run.gate.repo_root() / "tests"
    seen = {}
    for path in sorted(tests.rglob("*.py")):
        for line, args in _stand_ins(path):
            seen[f"{path.relative_to(tests)}:{line}"] = args.kwarg is not None or "kind" in {a.arg for a in [*args.args, *args.kwonlyargs]}
    assert len(seen) >= 8 and any(where.startswith("live/test_websocket_live.py") for where in seen), seen
    assert [where for where, takes in seen.items() if not takes] == []


SSH_ENTRY = {"credential_kind": "ssh_key", "ssh_user": "shop"}


def test_a_sign_in_whose_entry_holds_an_ssh_key_fills_no_slot():
    # Failed before: the slots were filled and accounts.resolve refused the key late, once the approval was there.
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(profile.load("web", "signin", catalog_profile="account"), copy.deepcopy(SIGNIN), 3000,
                          {"accounts": [dict(CUSTOMER, **SSH_ENTRY)]})
    assert str(refused.value) == run.ACCOUNT_NOT_PASSWORD


@pytest.mark.parametrize("who, words", [("customer", "ACCOUNT_NOT_PASSWORD"), ("owner", "OWNER_NOT_PASSWORD")])
def test_a_dry_run_of_a_sign_in_on_an_ssh_key_entry_is_refused_so_nobody_signs_it(world, tmp_path, who, words):
    # Failed before: the dry run gave dry_run, which is all knight approve --call asks before it signs.
    entries = [dict(e, **(SSH_ENTRY if e["id"] == who else {})) for e in (CUSTOMER, OWNER)]
    signed, public = signed_scope(tmp_path, *entries, name="swap")
    result = run.execute(copy.deepcopy(SWAP), signed, public, dry_run=True)
    assert (result.status, result.reasons) == ("refused", [getattr(run, words)])


def _emulate_at(address):
    scope_doc = copy.deepcopy(EMULATE_SCOPE)
    scope_doc["accounts"][0]["target"] = address
    scope_doc["emulation_hosts"] = [{"host": address, "ssh_ed25519": HOST_BODY}]
    return dict(copy.deepcopy(EMULATE_CALL), target=address), scope_doc


def test_an_emulate_call_to_an_ipv6_host_fills_no_slot_so_no_approval_is_asked_for_or_spent():
    # Failed before: it passed here and at the gate, and the tool refused it once its approval was spent.
    call, scope_doc = _emulate_at("fd00::5")
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(_atomic_prof(), call, 22, scope_doc)
    assert str(refused.value) == run.EMULATE_IPV6
    # An IPv4 address written the IPv6 way is that IPv4 host, which the image takes.
    call, scope_doc = _emulate_at("172.31.9.5")
    assert run.account_slots(_atomic_prof(), dict(call, target="::ffff:172.31.9.5"), 22, scope_doc)["emulate.ssh_host"] == HOST_BODY


LISTED = "{technique: T1082, guid: cccb070c-df86-4216-a5bc-9fb60c74e27c, name: List OS Information}"
TWO_WAYS = {
    "a key repeated in another case": f"format: knight-atomic-allowlist/1\ntests:\n  - {LISTED}\nTests: []\n",
    "a merge key": f"format: knight-atomic-allowlist/1\ntests:\n  - &one {LISTED}\n  - <<: *one\n    name: Another\n",
    "a key too many": f"format: knight-atomic-allowlist/1\nnote: x\ntests:\n  - {LISTED}\n",
    "a row with a key too many": "format: knight-atomic-allowlist/1\ntests:\n  - " + LISTED.replace("}", ", why: x}") + "\n",
    "a name that is no text": "format: knight-atomic-allowlist/1\ntests:\n  - " + LISTED.replace("List OS Information", "7") + "\n",
}


@pytest.mark.parametrize("case", sorted(TWO_WAYS))
def test_an_allowlist_two_readers_could_read_two_ways_lists_no_test(tmp_path, monkeypatch, case):
    # Failed before: the run loop read it with PyYAML's safe loader, which takes each of these.
    (tmp_path / "containers/invoke-atomic").mkdir(parents=True)
    (tmp_path / "containers/invoke-atomic" / "allowlist.yaml").write_text(TWO_WAYS[case], encoding="utf-8")
    monkeypatch.setattr(run.gate, "repo_root", lambda: tmp_path)
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(_atomic_prof(), copy.deepcopy(EMULATE_CALL), 22, copy.deepcopy(EMULATE_SCOPE))
    assert str(refused.value) == run.EMULATE_TEST_UNLISTED


def test_a_plain_allowlist_of_one_test_is_read(tmp_path, monkeypatch):
    # The control of the cases above: the same row in the form the repo checker takes.
    (tmp_path / "containers/invoke-atomic").mkdir(parents=True)
    (tmp_path / "containers/invoke-atomic" / "allowlist.yaml").write_text(f"format: knight-atomic-allowlist/1\ntests:\n  - {LISTED}\n", encoding="utf-8")
    monkeypatch.setattr(run.gate, "repo_root", lambda: tmp_path)
    assert run.account_slots(_atomic_prof(), copy.deepcopy(EMULATE_CALL), 22, copy.deepcopy(EMULATE_SCOPE))["atomic.technique"] == "T1082"


def test_an_emulate_calls_attack_id_is_its_tests_technique_and_not_the_profiles_list():
    # Failed before: every call recorded the profile's fixed T1082, whatever test it ran.
    prof = _atomic_prof()
    assert run.tried(prof, {"atomic.technique": "T1033"}) == ["T1033"] and list(prof.attack) == ["T1082"]
    assert run.tried(prof, {}) == ["T1082"]
    nmap = profile.load("scout", "nmap")
    assert run.tried(nmap, {}) == list(nmap.attack)


def test_the_chain_names_the_technique_of_the_test_an_emulate_call_ran(emulate, monkeypatch):
    slots = run.emulate_slots
    monkeypatch.setattr(run, "emulate_slots", lambda *a: {**slots(*a), "atomic.technique": "T1033"})
    emulate.fake.answers["invoke-atomic.run"] = lambda r: _row(technique="T1033")
    result = emulate.run()
    assert result.status == "done", result.reasons
    assert _call_entry()["data"]["attack_ids"] == ["T1033"] == sealed.body(result.record)["attack_ids"]


@pytest.mark.parametrize("answer, said", [((137, b"", b""), True), ((1, b"", b""), True), ((143, ATOMIC_ROW, b""), True),
                                          ((3, b"", b""), False), ((4, b"", b""), False), ((5, _row(exit_code=1), b""), False),
                                          ((6, ATOMIC_ROW, b""), False), ((0, ATOMIC_ROW, b""), False), ((0, b"no row", b""), False)])
def test_an_emulate_call_that_ended_with_no_word_of_its_cleanup_says_so_last(emulate, answer, said):
    # Failed before: exit 6 alone said anything of the host.
    emulate.fake.answers["invoke-atomic.run"] = lambda r: answer
    result = emulate.run()
    assert (run.ATOMIC_CUT in result.reasons) is said, result.reasons
    if said:
        assert result.reasons[-1] == run.ATOMIC_CUT and len(result.reasons) == 2
        assert _call_entry()["data"]["reasons"] == result.reasons == sealed.body(result.record)["reasons"]


def _ended(status="halted", tool="invoke-atomic", sent=None, code=None, cls=failure.POLICY):
    result = run.Result(status, {"tool": tool}, reasons=["why it ended"], exit_code=code, failure_class=cls)
    run.say_atomic_cut(result, {} if sent == "no commit" else {"change_outcome": {"sent": sent, "status": None, "replied": None}})
    return result.reasons


def test_the_words_of_a_cut_emulate_call_are_said_once_and_only_when_its_test_may_have_run():
    # A halt, the window's end and a time limit each end the call with no exit code of the script's own.
    assert _ended() == _ended("failed", cls=failure.TOOL) == ["why it ended", run.ATOMIC_CUT]
    for other in (_ended(tool="nmap"), _ended(sent=False), _ended(sent="no commit"), _ended("refused"), _ended("done"),
                  _ended("failed", cls=failure.INFRA_FATAL), _ended(code=5), _ended("done", code=6), _ended(tool="nmap", code=6)):
        assert other == ["why it ended"]
    # Failed before: a halt, a leak, a cap or a memory kill filed in place of exit 6 or 7 left the failed cleanup to a bare number.
    for code in run.ATOMIC_UNCLEAN:
        words = run.TOOL_EXIT_WORDS[("invoke-atomic", code)].strip(" ()")
        assert _ended(code=code) == ["why it ended", words] and "cleanup" in words
        said = run.Result("failed", {"tool": "invoke-atomic"}, reasons=[f"exit {code} ({words})"], exit_code=code, failure_class=failure.TOOL)
        run.say_atomic_cut(said, {"change_outcome": {"sent": None, "status": None, "replied": None}})
        assert said.reasons == [f"exit {code} ({words})"]
    twice = run.Result("halted", {"tool": "invoke-atomic"}, reasons=["why it ended", run.ATOMIC_CUT], failure_class=failure.POLICY)
    run.say_atomic_cut(twice, {"change_outcome": {"sent": None, "status": None, "replied": None}})
    assert twice.reasons == ["why it ended", run.ATOMIC_CUT]


@pytest.mark.parametrize("change, words", [
    (lambda c: None, None),
    (lambda c: c.update(account="nobody"), "ACCOUNT_UNLISTED"),
    (lambda c: c.update(target="172.31.9.77"), "ACCOUNT_UNLISTED"),
    (lambda c: c["inputs"].update(test="T1082/00000000-0000-0000-0000-000000000000"), "EMULATE_TEST_UNLISTED"),
    (lambda c: c.update(tool="nmap"), None),
    (lambda c: c.update(profile="other"), None),
    (lambda c: c.pop("target"), None),
    (lambda c: c.update(inputs=None), None),
])
def test_the_refusal_gate_check_asks_for_is_the_runs_own(change, words):
    call = copy.deepcopy(EMULATE_CALL)
    change(call)
    assert run.emulate_refusal(call, copy.deepcopy(EMULATE_SCOPE)) == (None if words is None else getattr(run, words))


# What docker inspect answers after each of Docker's own exits, as a daemon gives it: the exit of the docker run, the
# inspect's own exit, and the State's exit code and whether it holds a start time.
@pytest.mark.parametrize("code, inspected, held, ran, sent, said", [
    (127, 0, 127, False, False, False), (126, 0, 126, False, False, False),
    # No image, so no container; and a start that failed, where Docker writes 128 beside its own 125.
    (125, 1, None, False, None, True), (125, 0, 128, False, None, True),
    (127, 0, 127, True, None, True)], ids=["127 never ran", "126 never ran", "125 no container", "125 beside 128", "127 ran"])
def test_a_container_docker_never_started_changed_nothing_on_the_host_and_the_call_says_no_such_thing(emulate, code, inspected, held, ran, sent, said):
    """Docker's own record says the container never ran, so nothing was sent. Failed before: the last reason sent
    a person to look for a change that could not be there. A record that cannot say leaves it unknown."""
    emulate.fake.answers["invoke-atomic.run"] = lambda r: (code, b"", b"docker: the container did not start\n")
    reply = subprocess.CompletedProcess([], inspected, b"" if inspected else dockerinfo.state(held, started=ran), b"")
    emulate.fake.memory = lambda r, exited: container.MemoryRecord(False) if r.resolving else container.memory_record(reply, exited)
    result = emulate.run()
    assert result.status == "failed", result.reasons
    assert _call_entry()["data"]["change_outcome"]["sent"] is sent and (run.ATOMIC_CUT in result.reasons) is said, result.reasons


def test_only_dockers_own_exit_from_a_container_that_never_started_says_nothing_was_sent():
    for started, code, says in ((False, 125, True), (False, 127, True), (None, 125, False), (True, 127, False), (False, 1, False), (False, None, False)):
        extra = {"change_outcome": {"kind": "emulate", "started": None, "request_sha256": None}}
        assert run.told_started(started, code, extra) is started
        assert extra["change_outcome"]["started"] is (False if says else None), (started, code)
    assert run.told_started(False, 125, extra := {}) is False and extra == {}


# --- A caldera-import call through run.execute, on the fake backend ---------------------
# The import names its Caldera server from the signed scope (profile.caldera_server), opens its account's caldera_key
# alone and hands the client the key as its one frame, and the run keeps the steps the parser reads under
# caldera_steps, as parsed and with no target key. Each failed before the commit: the tool was proposed
# with no profile, no route row took a caldera_key, and run.py refused the field.
CALDERA_HOST = "juice-shop.lab.test"
CALDERA_OPERATION = "0d2ca8a4-1f2e-4b6a-9c1d-2e3f4a5b6c7d"
CALDERA_ACCOUNT = {"id": "red-key", "target": CALDERA_HOST, "role": "reader", "credential_ref": "lab-caldera",
                   "credential_kind": "caldera_key"}
CALDERA_ENTRY = {"id": "red-team", "target": CALDERA_HOST, "port": 8443, "scheme": "https", "account": "red-key"}
CALDERA_CALL = {"engagement": ENGAGEMENT, "run_id": "c1", "lane": "emulate", "tool": "caldera-import", "profile": "import",
                "target": CALDERA_HOST, "account": "red-key", "inputs": {"port": 8443, "operation": CALDERA_OPERATION}}
CALDERA_LOGS = SCRIPT.parents[2] / "tests" / "fixtures" / "caldera-import" / "event-logs.json"


CALDERA_SCOPE = {"accounts": [CALDERA_ACCOUNT], "caldera_servers": [CALDERA_ENTRY]}


def caldera_world(tmp_path, monkeypatch, secret: bytes, more_accounts=(), extra_scope=None):
    """The caldera_key account and its server signed, the key sealed, the gate allowing, the stand-in backend naming the
    host, and spies on the kinds and keys the harness opens, what it zeroes and stores, and the readings caldera_key_hit
    makes of the output (json_folded)."""
    doc = accounts_doc(CALDERA_ACCOUNT, *more_accounts)
    doc["scope"]["caldera_servers"] = [CALDERA_ENTRY]
    doc["scope"].update(extra_scope or {})
    path = tmp_path / "caldera.yaml"
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "caldera.key", tmp_path / "caldera.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    signed = scope.verify(path, public)
    accounts.add(ENGAGEMENT, "red-key", bytearray(secret), signed, kind=accounts.CALDERA_KEY)
    w = SimpleNamespace(signed=signed, public=public, private=private, secret=secret, kinds=[], asked=[], opened=[], zeroed=[],
                        stored=[], readings=[])
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: w.asked.append(dict(call)) or run.gate.Decision(True, []))
    w.fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={CALDERA_HOST: "10.20.0.5"}, rootless=True))
    real_resolve, real_zero, real_store, real_folded = accounts.resolve, run.zero_token, run.store_evidence, run.json_folded

    def resolve(*a, **k):
        w.kinds.append(k.get("kind"))
        got = real_resolve(*a, **k)
        w.opened.append(got)
        return got

    def zero(buffer):
        w.zeroed.append(buffer)
        real_zero(buffer)

    def stored(engagement, data):
        w.stored.append(bytes(data))
        return real_store(engagement, data)

    def spy(read):
        def reading(stream):
            made = read(stream)
            w.readings.append(made)
            return made
        return reading

    monkeypatch.setattr(accounts, "resolve", resolve)
    monkeypatch.setattr(run, "zero_token", zero)
    monkeypatch.setattr(run, "store_evidence", stored)
    monkeypatch.setattr(run, "json_folded", spy(real_folded))
    monkeypatch.setattr(run, "case_folded", spy(run.case_folded))
    w.run = lambda call=None, **kw: run.execute(copy.deepcopy(call or CALDERA_CALL), signed, public, **kw)
    return w


@pytest.fixture
def caldera(tmp_path, home, monkeypatch):  # noqa: F811 (the fixture test_run defines)
    return caldera_world(tmp_path, monkeypatch, b"lab-canary-" + secrets.token_hex(16).encode())


def _key_buffers_zero(world) -> bool:
    """The opened key, and the two copies of the key's length the harness zeroes, its watch and its copy folded to lower
    case, all zero by the end of the call."""
    (opened,) = world.opened
    keyed = {id(b): b for b in world.zeroed if len(b) == len(world.secret)}
    return _zeroed(opened.key) and len(keyed) == 2 and all(_zeroed(b) for b in keyed.values())


def test_knight_approve_prints_the_operation_an_import_reads(caldera, tmp_path, capsys, monkeypatch):
    # It named the tool, the target and the account, and the operation nowhere. It stands
    # there before the key file signs. The call signed is the one a dry run gives back, its hashes in it.
    from knight import approval, cli

    dry = caldera.run(dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    call, out = tmp_path / "import.json", tmp_path / "import.approval.json"
    call.write_text(json.dumps(dry.call))
    before, sign = [], approval.sign
    monkeypatch.setattr(approval, "sign", lambda *a, **kw: (before.append(capsys.readouterr().out), sign(*a, **kw))[1])
    assert cli.main(["approve", "--scope", str(tmp_path / "caldera.yaml"), "--key", str(caldera.private), "--call", str(call), "--out", str(out)]) == 0, capsys.readouterr().err
    shown = before[0].splitlines()
    assert len(before) == 1 and f"  operation {CALDERA_OPERATION}" in shown
    assert all(any(line.startswith(word) for line in shown) for word in ("  requests   ", "  wall time  ")), shown
    assert "\n  account red-key\n" in capsys.readouterr().out and out.is_file()


def test_a_caldera_import_names_its_server_opens_its_key_alone_and_keeps_the_steps_apart(caldera, tmp_path):
    body = CALDERA_LOGS.read_bytes()
    caldera.fake.answers["caldera-import.import"] = lambda r: body
    result = caldera.run()
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert caldera.kinds == [accounts.CALDERA_KEY]
    # A name target is asked about twice, at qualify and with the address the lookup gave (test_run's pin), and each ask
    # names the server the harness took from the signed scope, the egress port and the account.
    assert len(caldera.asked) == 2, caldera.asked
    for asked in caldera.asked:
        assert asked["caldera_server"] == "red-team" and asked["egress_port"] == 8443 and asked["account"] == "red-key"
    (tool,) = [r for r in _tools(caldera.fake) if r.tool_box is not None]
    assert tool.key_stdin == frame(caldera.secret)
    argv = tool.argv
    for flag, value in (("--address", "10.20.0.5"), ("--server-name", CALDERA_HOST), ("--port", "8443"), ("--operation", CALDERA_OPERATION)):
        assert argv[argv.index(flag) + 1] == value, flag
    steps = parse.caldera_import_v1(body)
    assert result.caldera_steps == steps and len(steps) == 4 and all("target" not in step for step in steps)
    assert result.assets is None and body in caldera.stored
    # The key, raw, percent-encoded or in base64, is in no place the harness writes, the stored evidence included.
    for form in forms(caldera.secret):
        assert _token_places(caldera, result, tmp_path, token=form) == [], form
    assert _key_buffers_zero(caldera)
    # The four readings of the output the key's search made, both streams read as JSON and as plain text, are zero too,
    # those of standard output not empty.
    assert len(caldera.readings) == 4 and max(len(b) for b in caldera.readings) > 0 and all(not any(b) for b in caldera.readings)


def test_an_imports_chain_entry_counts_its_steps_by_technique_as_calderas_word_and_names_no_host(caldera):
    # The score reads the chain alone, so the entry says what the sealed record's steps name, in counts. Failed before: no
    # entry said that an import had read a step.
    caldera.fake.answers["caldera-import.import"] = lambda r: CALDERA_LOGS.read_bytes()
    assert caldera.run().status == "done"
    held = _call_entry()["data"]["imported"]
    assert held == {"operation": CALDERA_OPERATION, "basis": "derived", "steps": 4, "unnamed": 2, "left_out": 0, "techniques": [
        {"technique": "T1003.001", "steps": 1, "succeeded": 0}, {"technique": "T1033", "steps": 1, "succeeded": 1}]}
    assert "emu-win-01" not in audit.read_text(ENGAGEMENT).lower()
    # An empty operation says that it held none, and a call that read nothing says nothing.
    caldera.fake.answers["caldera-import.import"] = lambda r: b"[]"
    assert caldera.run({**CALDERA_CALL, "run_id": "c2"}).status == "done"
    assert _call_entry()["data"]["imported"] == {**held, "steps": 0, "unnamed": 0, "techniques": []}
    caldera.fake.answers["caldera-import.import"] = lambda r: b"{}"
    assert caldera.run({**CALDERA_CALL, "run_id": "c3"}).status == "failed" and "imported" not in _call_entry()["data"]


def test_only_an_imports_own_entry_says_what_caldera_steps_name():
    # A record under caldera_steps that another tool's call filed names no operation: its entry says nothing of them, and still stands. The
    # score reads the same lane and tool. Failed before: a KeyError after the tool ran, before the outcome was written.
    from knight import defender

    assert defender.IMPORT == run.profile.CALDERA_TOOL
    steps = [{"technique": "T1033", "status": 0}]
    assert run.imported_steps({"lane": "scout", "tool": "nmap", "inputs": {"port_profile": "top100"}}, steps) is None
    assert run.imported_steps({**CALDERA_CALL, "tool": "invoke-atomic"}, steps) is None
    assert run.imported_steps(CALDERA_CALL, None) is None and run.imported_steps(CALDERA_CALL, steps)["steps"] == 1


def test_an_import_of_more_techniques_than_an_entry_keeps_says_how_many_it_left_out():
    steps = [{"technique": f"T{1000 + n}", "status": 0} for n in range(run.IMPORTED_MAX + 3)]
    held = run.imported_steps(CALDERA_CALL, steps)
    assert (len(held["techniques"]), held["left_out"], held["steps"]) == (run.IMPORTED_MAX, 3, run.IMPORTED_MAX + 3)


def test_the_key_its_watch_and_its_folded_copy_are_zero_after_an_import_refused_once_it_was_opened(caldera, idle_daemons):
    # A halt lands once the tool's guard is up: the key is open, the commit refuses the start, and no frame is fed, so
    # the output is never searched and only the call's own end zeroes the folded copy.
    caldera.fake.on_guard_start = lambda r: None if r.resolving else audit.halt(ENGAGEMENT, "stand-in halt", "operator-1")
    result = caldera.run()
    assert result.status in ("refused", "halted"), (result.status, result.reasons)
    assert [t.key_stdin for t in _tools(caldera.fake)] == [None] * len(_tools(caldera.fake))
    assert caldera.readings == [] and _key_buffers_zero(caldera)


def test_a_dry_run_of_an_import_never_opens_the_key_and_starts_nothing(caldera, monkeypatch):
    monkeypatch.setattr(accounts, "resolve", _never("accounts.resolve"))
    result = caldera.run(dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert caldera.opened == [] and _tools(caldera.fake) == []


# The import's scheme input defaults to https, its server entry's one scheme, so the lab's authority reaches the client
# on the lab network though the call names no scheme: the harness hands _lab_bundle the profile's values, never the
# call's raw inputs. Failed before: the call named no scheme input, so the client read the pinned bundle alone.
def test_an_import_on_the_lab_network_is_handed_the_lab_bundle_though_it_names_no_scheme(caldera):
    _keep_a_lab_authority()
    caldera.fake.answers["caldera-import.import"] = lambda r: CALDERA_LOGS.read_bytes()
    result = caldera.run()
    data = lab.bundle()
    assert result.status == "done", (result.status, result.reasons, result.detail)
    (tool,) = [r for r in _tools(caldera.fake) if r.tool_box is not None]
    assert tool.bundle == data and tool.isolation.network == lab.NETWORK
    assert sealed.body(result.record)["lab_bundle_sha256"] == hashlib.sha256(data).hexdigest()


# Steps that claim an in-scope target, an out-of-scope address and a name are kept the same way: as steps, with no
# target key, and none as an asset.
def test_a_caldera_step_host_is_never_an_asset_a_target_or_a_scope_match(caldera):
    body = CALDERA_LOGS.read_bytes().replace(b'"host": "emu-host-01"', b'"host": "juice-shop.lab.test"', 1)
    body = body.replace(b'"host": "emu-host-01"', b'"host": "203.0.113.99"', 1)
    caldera.fake.answers["caldera-import.import"] = lambda r: body
    result = caldera.run()
    assert result.status == "done", (result.status, result.reasons, result.detail)
    hosts = [step["host"] for step in result.caldera_steps]
    assert {"juice-shop.lab.test", "203.0.113.99", "emu-host-01"} <= set(hosts), hosts
    assert all("target" not in step for step in result.caldera_steps) and result.assets is None
    assert not run.assets(ENGAGEMENT, "c1")


# A caldera_key is the key alone, a colon one of its bytes: the harness watches the output for the whole key, never the
# part after a colon, which here is one byte any output holds.
def test_a_caldera_key_holding_a_colon_is_watched_whole(tmp_path, home, monkeypatch):  # noqa: F811
    world = caldera_world(tmp_path, monkeypatch, b"lab-canary-0123456789abcdef:s")
    world.fake.answers["caldera-import.import"] = lambda r: CALDERA_LOGS.read_bytes()
    result = world.run()
    assert result.status == "done", (result.status, result.reasons, result.detail)


def _escaped(key: bytes, upper: bool = False) -> bytes:
    """`key` with every byte a JSON \\u escape, its hex digits in lower case or in upper case."""
    return "".join(f"\\u{byte:04X}" if upper else f"\\u{byte:04x}" for byte in key).encode()


# A key the server sends back escaped or in another case passes the raw watch, and the parser would read it back and
# fold it into a step's host. Before anything is kept, the output is read as a JSON
# reader reads it and folded, and a hit keeps neither stream, no evidence and
# no step, as a raw hit keeps none. Failed before: the steps were refused once parsed, with the raw body already stored.
@pytest.mark.parametrize("spell", [
    pytest.param(lambda key: _escaped(key), id="escaped"),
    pytest.param(lambda key: _escaped(key, upper=True), id="escaped-upper-hex"),
    pytest.param(lambda key: key.swapcase(), id="another-case"),
    pytest.param(lambda key: key.replace(b"/", b"\\/"), id="solidus-escaped"),
    pytest.param(lambda key: key[:9] + _escaped(key[9:14]) + key[14:].upper(), id="mixed"),
])
def test_output_that_holds_the_key_escaped_or_in_another_case_keeps_neither_stream(tmp_path, home, monkeypatch, spell):  # noqa: F811
    secret = b"Lab-Canary-Escaped/KEY-0123456789"
    world = caldera_world(tmp_path, monkeypatch, secret)
    spelled = spell(secret)
    body = CALDERA_LOGS.read_bytes().replace(b'"host": "EMU-WIN-01"', b'"host": "' + spelled + b'"')
    assert secret not in body, "the raw watch alone would find it"
    world.fake.answers["caldera-import.import"] = lambda r: body
    result = world.run()
    assert result.status == "failed" and result.reasons[0] == run.CALDERA_KEY_IN_OUTPUT, (result.status, result.reasons)
    assert sealed.body(result.record)["failure"] == "key_in_output"
    assert world.stored == [] and result.evidence_sha256 is None and result.caldera_steps is None and result.assets is None


@pytest.mark.parametrize("where", ["host", "stderr"])
def test_output_that_holds_the_key_raw_keeps_neither_stream_in_the_caldera_keys_own_words(tmp_path, home, monkeypatch, where):  # noqa: F811
    secret = b"lab-canary-" + secrets.token_hex(16).encode()
    world = caldera_world(tmp_path, monkeypatch, secret)
    body = CALDERA_LOGS.read_bytes()
    if where == "host":
        body = body.replace(b'"host": "EMU-WIN-01"', b'"host": "' + secret + b'"')
    world.fake.answers["caldera-import.import"] = lambda r: (0, body, secret.upper() if where == "stderr" else b"")
    result = world.run()
    assert result.status == "failed" and result.reasons[0] == run.CALDERA_KEY_IN_OUTPUT, (result.status, result.reasons)
    assert run.PASSWORD_IN_OUTPUT not in result.reasons
    assert world.stored == [] and result.evidence_sha256 is None and result.caldera_steps is None


# A stream cut on an escape's edge, inside an escape, or just after a lone backslash ends in the key's first bytes as JSON
# reads them back; the reading stops at the last whole byte, so each is a tail (failed before, when a cut escape read
# as a zero byte and its digits).
@pytest.mark.parametrize("ending", [
    pytest.param(lambda key: _escaped(key[:6]), id="on-an-edge"),
    pytest.param(lambda key: _escaped(key[:6])[:-2], id="inside-an-escape"),
    pytest.param(lambda key: _escaped(key[:6]) + b"\\", id="a-lone-backslash"),
])
def test_output_cut_in_the_escaped_key_is_a_tail_in_the_caldera_keys_own_words(tmp_path, home, monkeypatch, ending):  # noqa: F811
    secret = b"Lab-Canary-Escaped/KEY-0123456789"
    world = caldera_world(tmp_path, monkeypatch, secret)
    cut = CALDERA_LOGS.read_bytes()[:200] + ending(secret)
    world.fake.answers["caldera-import.import"] = lambda r: (137, cut, b"")
    result = world.run()
    assert run.CALDERA_KEY_TAIL_IN_OUTPUT in result.reasons, (result.status, result.reasons)
    assert run.PASSWORD_TAIL_IN_OUTPUT not in result.reasons
    assert world.stored == [] and result.evidence_sha256 is None


def test_json_folded_reads_a_strings_text_back_as_json_does_and_folds_it_to_lower_case(monkeypatch):
    rng = random.Random(23)
    alphabet = [chr(c) for c in range(0x20, 0x7F)] + ["\n", "\t", "\b", "\f", "\r", "\x01"]

    def every_escape(text):
        out = []
        for c in text:
            choices = [f"\\u{ord(c):04x}", f"\\u{ord(c):04X}"]
            if " " <= c and c not in '"\\':
                choices.append(c)
            if c == "/":
                choices.append("\\/")
            out.append(rng.choice(choices))
        return '"' + "".join(out) + '"'

    for _ in range(400):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randrange(0, 40)))
        for spelled in (json.dumps(text), every_escape(text)):
            assert json.loads(spelled) == text
            assert run.json_folded(spelled.encode())[1:-1] == text.lower().encode(), spelled
    # An escape of a byte past ASCII, one that is no escape, and a \\u without four hex digits read as zero bytes, which no
    # key holds; an escape the stream's end cuts reads as nothing, so the reading ends on its last whole byte.
    assert run.json_folded(b"\\u00e9\\ud83d\\ude00") == bytes(3)
    assert run.json_folded(b"\\x") == b"\x00" and run.json_folded(b"A\\u12zz B") == b"a\x0012zz b"
    assert run.json_folded(b"A\\u12") == b"a" and run.json_folded(b"AB\\") == b"ab" and run.json_folded(b"AB\\u004") == b"ab"
    # The parser's JSON reader takes a \\u escape of four hex digits alone, as json_folded reads it, so no spelling the
    # reader takes as a byte reads here as another.
    for lenient in ('"\\u+041"', '"\\u 041"', '"\\u0_41"', '"\\u041"'):
        with pytest.raises(json.JSONDecodeError):
            json.loads(lenient)
    # The one work buffer is zeroed, and is not the reading handed back.
    zeroed = []
    monkeypatch.setattr(run, "zero_token", lambda buffer: zeroed.append(buffer) or buffer.__setitem__(slice(None), bytes(len(buffer))))
    reading = run.json_folded(b'"KEY\\u0041"')
    assert reading == b'"keya"' and len(zeroed) == 1 and zeroed[0] is not reading and _zeroed(zeroed[0])


def test_case_folded_folds_the_capitals_alone_and_zeroes_its_one_copy(monkeypatch):
    # The reading that finds a key sent back in another case behind a backslash: every ASCII capital folded, every
    # other byte as it was, escapes included. Its
    # one copy is zeroed and is not the reading handed back; the mutation run found the zero deleted and
    # nothing failing.
    every = bytes(range(256))
    assert run.case_folded(every) == every.lower() and run.case_folded(b"\\KEY\\u0041\xc9") == b"\\key\\u0041\xc9"
    zeroed = []
    monkeypatch.setattr(run, "zero_token", lambda buffer: zeroed.append(buffer) or buffer.__setitem__(slice(None), bytes(len(buffer))))
    reading = run.case_folded(bytearray(b"KEY\\u0041"))
    assert reading == b"key\\u0041" and len(zeroed) == 1 and zeroed[0] is not reading and _zeroed(zeroed[0])


def test_caldera_key_hit_finds_the_key_raw_escaped_or_in_another_case_and_a_cut_tail_of_it():
    key = b"Lab-Canary/KEY-0123456789"
    folded = bytearray(key.lower())

    def proc(out, err=b"", code=0):
        return subprocess.CompletedProcess([], code, stdout=out, stderr=err)

    escaped = _escaped(key)
    for spelled in (key, escaped, key.swapcase(), key.replace(b"/", b"\\/")):
        assert run.caldera_key_hit(folded, proc(b'[{"host": "' + spelled + b'"}]'), (False, False)) == run.TOKEN_WHOLE, spelled
        assert run.caldera_key_hit(folded, proc(b"[]", spelled), (False, False)) == run.TOKEN_WHOLE, spelled
    assert run.caldera_key_hit(folded, proc(b'[{"host": "emu-host-01"}]'), (False, False)) is None
    cut = b'[{"host": "' + escaped[:30]
    for ending in (cut, cut + escaped[30:33], cut + b"\\"):
        assert run.caldera_key_hit(folded, proc(ending, code=137), (True, True)) == run.TOKEN_TAIL, ending
        assert run.caldera_key_hit(folded, proc(ending), (False, False)) is None, ending
    # Each stream's tail is read under that stream's own cut flag, standard output's first (a
    # copy with the two readings swapped passed, since every test handed equal flags).
    for start in (cut, b'[{"host": "' + key.swapcase()[:6]):
        assert run.caldera_key_hit(folded, proc(start, b"refused"), (True, False)) == run.TOKEN_TAIL, start
        assert run.caldera_key_hit(folded, proc(start, b"refused"), (False, True)) is None, start
        assert run.caldera_key_hit(folded, proc(b"[]", start), (False, True)) == run.TOKEN_TAIL, start
        assert run.caldera_key_hit(folded, proc(b"[]", start), (True, False)) is None, start
    # A backslash just before the key in another case reads, as JSON, as an escape that takes the key's first byte; the
    # plain reading folded to lower case still finds it.
    assert run.caldera_key_hit(folded, proc(b'[{"host": "\\' + key.swapcase() + b'"}]'), (False, False)) == run.TOKEN_WHOLE
    assert folded == key.lower(), "the folded key is read in place"


def test_caldera_key_hit_zeroes_every_reading_it_made_when_a_later_one_fails(monkeypatch):
    made, calls = [], []
    real = run.json_folded

    def folded(stream):
        calls.append(stream)
        if len(calls) == 2:
            raise MemoryError("a stand-in for a reading that could not be made")
        made.append(real(stream))
        return made[-1]

    monkeypatch.setattr(run, "json_folded", folded)
    with pytest.raises(MemoryError):
        run.caldera_key_hit(bytearray(b"lab-canary-key-0123"), subprocess.CompletedProcess([], 0, stdout=b"[1]", stderr=b"err"), (False, False))
    assert len(made) == 1 and _zeroed(made[0])


def _import_prof():
    return profile.load("emulate", "caldera-import", catalog_profile="import")


def test_the_account_route_is_read_from_the_row_never_from_the_slots():
    assert run.account_route(_import_prof(), CALDERA_CALL) == (True, accounts.CALDERA_KEY)
    assert run.account_route(_atomic_prof(), EMULATE_CALL) == (True, accounts.SSH_KEY)
    assert run.account_route(profile.load("web", "signin", catalog_profile="account"), SIGNIN) == (True, accounts.PASSWORD)
    other = {"lane": "web", "tool": "zap", "profile": "baseline"}
    assert run.account_route(profile.load("web", "zap", catalog_profile="baseline"), other) == (False, None)


# The Caldera route holds the call's account to the signed scope before the gate, as emulate_slots holds an
# invoke-atomic call's, and fills no slot. Failed before: a caldera_key row fell
# to the sign-in path, which refused every import with NO_SIGNIN_STEP.
@pytest.mark.parametrize("change, words", [
    (lambda c, s: c.pop("account"), run.NO_ACCOUNT),
    (lambda c, s: c.update(account=""), run.NO_ACCOUNT),
    (lambda c, s: c.update(account="nobody"), run.ACCOUNT_UNLISTED),
    (lambda c, s: c.update(target="shop-two.lab.test"), run.ACCOUNT_UNLISTED),
    (lambda c, s: s["accounts"].append(dict(CALDERA_ACCOUNT)), run.ACCOUNT_UNLISTED),
    (lambda c, s: s.update(accounts={"red-key": CALDERA_ACCOUNT}), run.ACCOUNT_UNLISTED),
    (lambda c, s: s["accounts"][0].pop("credential_kind"), run.CALDERA_KIND),
    (lambda c, s: s["accounts"][0].update(credential_kind="ssh_key"), run.CALDERA_KIND),
    (lambda c, s: c.pop("caldera_server"), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: c.update(caldera_server="blue-team"), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: s["caldera_servers"][0].update(account="blue-key"), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: s["caldera_servers"][0].pop("account"), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: s.pop("caldera_servers"), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: s.update(caldera_servers={"red-team": CALDERA_ENTRY}), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: s["caldera_servers"].append(dict(CALDERA_ENTRY)), run.CALDERA_NOT_ITS_SERVER),
    # A call that names no server, or one that is not text, names none, though an entry's id is missing, null or the
    # same non-text value (None equalled None).
    (lambda c, s: (c.pop("caldera_server"), s["caldera_servers"][0].pop("id")), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: (c.pop("caldera_server"), s["caldera_servers"][0].update(id=None)), run.CALDERA_NOT_ITS_SERVER),
    (lambda c, s: (c.update(caldera_server=7), s["caldera_servers"][0].update(id=7)), run.CALDERA_NOT_ITS_SERVER),
])
def test_an_import_outside_the_signed_scope_is_refused_before_the_gate_and_fills_no_slot(change, words):
    call, scope_doc = dict(copy.deepcopy(CALDERA_CALL), caldera_server="red-team"), copy.deepcopy(CALDERA_SCOPE)
    # A server entry that is no mapping is passed over, not read.
    scope_doc["caldera_servers"].append("red-team")
    assert run.account_slots(_import_prof(), call, 8443, scope_doc) == {}
    change(call, scope_doc)
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(_import_prof(), call, 8443, scope_doc)
    assert str(refused.value) == words


# The binding both ways, before the gate and before any key is read: a
# caldera-import call naming an account of another kind is refused in CALDERA_KIND, and an invoke-atomic call naming a
# caldera_key account in EMULATE_KIND.
def test_an_import_naming_another_kind_of_account_is_refused_before_its_key_is_read(tmp_path, home, monkeypatch):  # noqa: F811
    atomic = dict(ATOMIC_ACCOUNT, target=CALDERA_HOST)
    host = {"start_state": {"kind": "assumed_breach", "identities": ["atomic"]},
            "emulation_hosts": [{"host": CALDERA_HOST, "addresses": ["10.20.0.5"], "ssh_ed25519": HOST_BODY}]}
    world = caldera_world(tmp_path, monkeypatch, b"lab-canary-" + secrets.token_hex(16).encode(),
                          more_accounts=(atomic, dict(BARE_CUSTOMER)), extra_scope=host)
    for named in ("atomic", "customer"):
        result = world.run(dict(CALDERA_CALL, account=named))
        assert (result.status, result.reasons) == ("refused", [run.CALDERA_KIND]), (named, result.status, result.reasons)
    result = world.run(dict(EMULATE_CALL, target=CALDERA_HOST, account="red-key"))
    assert (result.status, result.reasons) == ("refused", [run.EMULATE_KIND]), (result.status, result.reasons)
    assert world.kinds == [] and world.asked == [] and [r for r in _tools(world.fake) if r.tool_box is not None] == []


# Through the real gate: a gray_box scope's import, under its own signed approval, runs
# and opens its key once; one to a port no caldera_servers entry lists is refused before the gate and opens no key.
@needs_opa
def test_the_real_gate_allows_a_signed_import_and_one_to_an_unlisted_port_opens_no_key(tmp_path, home, monkeypatch):  # noqa: F811
    world = caldera_world(tmp_path, monkeypatch, b"lab-canary-" + secrets.token_hex(16).encode(),
                          extra_scope={"knowledge": {"level": "gray_box"}})
    world.fake.answers["caldera-import.import"] = lambda r: CALDERA_LOGS.read_bytes()
    monkeypatch.setattr(run.gate, "ask", REAL_ASK)
    unsigned = world.run(dict(CALDERA_CALL, run_id="c0"))
    assert unsigned.status == "refused" and unsigned.gate_refused and world.kinds == [], (unsigned.status, unsigned.reasons)
    dry = world.run(dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    result = world.run(approval_doc=approval.sign(dry.call, world.signed["operator"], world.private))
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert world.kinds == [accounts.CALDERA_KEY] and len(result.caldera_steps) == 4
    other = world.run(dict(CALDERA_CALL, run_id="c2", inputs=dict(CALDERA_CALL["inputs"], port=9443)))
    assert (other.status, other.reasons) == ("refused", [run.CALDERA_NOT_ITS_SERVER]), (other.status, other.reasons)
    assert world.kinds == [accounts.CALDERA_KEY]


# --- Failed sign-ins are counted and stopped before the client's lock --------------------------
# a wrong or rotated password cost one failed login for each signed call, nothing
# counted them, and a refused password read as a missing session, so a tester signed again and a client's account locked.
# Each test below failed before c4.

LOCKED = "have shown no login, or have not ended yet, since the last that did, and the signed scope says the account locks at"
REAL_SHOWN = getattr(accounts, "shown", None)


def _tries(w, *words, start=1):
    """One call for each word, None for a sign-in that works; the results."""
    out = []
    for n, word in enumerate(words, start):
        w.fake.answers["signin.account"] = lambda r, word=word: signin_line(w.session) if word is None else error_line(word)
        out.append(w.run(w.call(run_id=f"t{n}")))
    return out


def test_two_refused_passwords_stop_the_third_before_it_is_opened(world):
    first, second = _tries(world, "login_refused", "login_refused")
    assert [r.reasons for r in (first, second)] == [[SIGNIN_WORDS["login_refused"][0]]] * 2
    assert len(world.opened) == 2
    (third,) = _tries(world, None, start=3)
    assert (third.status, third.failure_class) == ("refused", failure.POLICY) and LOCKED in third.reasons[0], third.reasons
    # Never opened, never started, and the reason names no account.
    assert len(world.opened) == 2 and len([e for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED]) == 2
    assert "customer" not in third.reasons[0] and "3 (lockout_after), so Knight stops one before it" in third.reasons[0]


@pytest.mark.parametrize("word", ["login_refused", "no_session", "redirect", "second_cookie", "bad_session", "timeout", "bad_reply", "fault", "check_refused", "check_open"])
def test_every_end_that_may_have_cost_the_account_a_try_counts(world, word):
    _tries(world, word, word)
    (third,) = _tries(world, None, start=3)
    assert third.status == "refused" and LOCKED in third.reasons[0], (word, third.reasons)


@pytest.mark.parametrize("word", ["refused", "tls_failed", "bad_frame", "bad_argument", "proxy_refused"])
def test_an_end_that_sent_nothing_does_not_count(world, word):
    _tries(world, word, word, word)
    (last,) = _tries(world, None, start=4)
    assert last.status == "done", (word, last.reasons)


# A site may answer a wrong password 200 with its login page and a fresh cookie, so a session shows nothing.
# Failed before the round: each of these read as a login that worked, and set the count back.
@pytest.mark.parametrize("check, word", [(401, "check_refused"), (302, "redirect"), (200, "check_open"), (200, "timeout")])
def test_a_wrong_password_that_gets_a_cookie_is_counted(world, check, word):
    line = {**json.loads(signin_line(world.session)), "check_status": check, "error": word}
    if word == "timeout":
        line |= {"check_status": None, "check_body_sha256": None, "check_body_bytes": None}
    assert parse.signin_v1(json.dumps(line).encode() + b"\n") and accounts.outcomes(line, "k") == {"k": accounts.UNPROVEN}
    world.fake.answers["signin.account"] = lambda r: json.dumps(line).encode() + b"\n"
    results = [world.run(world.call(run_id=f"c{n}")) for n in range(3)]
    assert [r.status for r in results] == ["failed", "failed", "refused"] and LOCKED in results[2].reasons[0]
    assert "check_path is a page this account may read" in results[2].reasons[0] and len(world.opened) == 2


# An upgrade has no check, and a swap goes on past a check page that anyone gets, so each of them and a seed opens a password
# only after a done account call of that same key. Failed before: the swap ran, and six wrong passwords that each got a cookie counted as none.
def test_a_swap_opens_no_password_until_an_account_call_has_shown_each(swap_world, monkeypatch):
    monkeypatch.setattr(accounts, "shown", REAL_SHOWN)
    w = swap_world
    w.fake.answers["signin.account"] = lambda r: signin_line(w.session)
    seen = []
    for n, who in enumerate(("customer", "owner", None)):
        result = w.run(w.swap(run_id=f"w{n}"))
        seen.append((result.status, len(w.opened), result.reasons))
        if who is not None:
            assert w.run(w.call(run_id=f"a{n}", account=who)).status == "done"
    assert [s[:2] for s in seen] == [("refused", 0), ("refused", 1), ("done", 4)], seen
    assert "for the call's test account works" in seen[0][2][0] and "for the call's owner account works" in seen[1][2][0]
    assert all("run signin/account for it first" in s[2][0] for s in seen[:2])
    # Once shown, a swap that ends well changes no count, however many run, and says that it shows nothing itself.
    more = [w.run(w.swap(run_id=f"m{n}")) for n in range(4)]
    assert [r.status for r in more] == ["done"] * 4
    assert _entry(more[-1])["sign_ins"] == {w.owner_key_id: accounts.SESSION, w.key_id: accounts.SESSION}
    # One that ends in an error is a failed try for each password it sent.
    w.fake.answers["signin.swap"] = lambda r: json.dumps({**json.loads(swap_line()), "checks": None, "rounds": None, "actor_signin_status": 403, "error": "login_refused"}).encode() + b"\n"
    assert w.run(w.swap(run_id="e1")).status == "failed"
    entries = audit.read(ENGAGEMENT)
    assert (accounts.failed_in_a_row(entries, w.owner_key_id), accounts.failed_in_a_row(entries, w.key_id)) == (1, 1)


def test_an_upgrade_and_a_seed_wait_for_the_account_call_too(upgrade_world, monkeypatch):
    monkeypatch.setattr(accounts, "shown", REAL_SHOWN)
    w = upgrade_world
    w.fake.answers["signin.account"] = lambda r: signin_line(w.session)
    early = w.run(w.upgrade(run_id="u0"))
    assert early.status == "refused" and "run signin/account for it first" in early.reasons[0] and w.opened == []
    assert w.run(w.call(run_id="a0")).status == "done"
    assert w.run(w.upgrade(run_id="u1")).status == "done"
    # The seed's own words, asked of the function: no profile but the account's is let past.
    for name in ("swap", "seed", "upgrade", None, "other"):
        assert accounts.unshown({"engagement": ENGAGEMENT, "profile": name, "account": "customer"}, w.signed, []) is None
        added = [e for e in audit.read(ENGAGEMENT) if e["kind"] == "tool_key"]
        assert "first" in accounts.unshown({"engagement": ENGAGEMENT, "profile": name, "account": "customer"}, w.signed, added)
    assert accounts.unshown({"engagement": ENGAGEMENT, "profile": "account", "account": "customer"}, w.signed, added) is None


def test_a_replaced_password_is_not_shown_by_the_old_ones_account_call():
    def pair(start, key, word, status="done"):
        return [{"seq": start, "kind": audit.CALL_STARTED, "data": {"credential_key_ids": [key]}},
                {"seq": start + 1, "kind": "call", "data": {"start_entry": start, "status": status, "sign_ins": {key: word}}}]

    assert accounts.shown(pair(1, "old", "in"), "old") and not accounts.shown(pair(1, "old", "in"), "new")
    # A call that was not done shows nothing, whatever its line said, and counts.
    assert not accounts.shown(pair(1, "k", "in", "failed"), "k") and accounts.failed_in_a_row(pair(1, "k", "in", "failed"), "k") == 1
    assert not accounts.shown(pair(1, "k", "session"), "k")


# A password with a quote or a backslash is searched for as an encoder would write it. Failed before: only its own
# bytes were.
# A ~ below stands for a backslash, so what is searched for reads as it is written.
@pytest.mark.parametrize("written", ['pa~"s~~w&<~/ 1', 'pa~"s~~w&</ 1', 'pa~"s~~w~u0026~u003c/ 1', "pa&quot;s~w&amp;&lt;/ 1", "pa&#34;s~w&amp;&lt;/ 1",
                                     "pa%22s%5Cw%26%3C%2F%201", "pa%22s%5Cw%26%3C%2F+1"])
def test_a_password_an_encoder_rewrote_is_found_in_the_output(written):
    back = bytes((92,))
    password, written = b'pa"s~w&</ 1'.replace(b"~", back), written.encode().replace(b"~", back)
    assert password not in written
    watch = bytearray(password)
    held = subprocess.CompletedProcess([], 0, b'{"x": "' + written + b'"}', b"")
    assert run.passwords_in_output((None, watch), held, (False, False)) == run.TOKEN_WHOLE
    assert bytes(watch) == password
    clean = subprocess.CompletedProcess([], 0, b'{"x": "pa s w 1"}', b"")
    assert run.passwords_in_output((watch,), clean, (False, False)) is None


# A seed never writes the member its own account signs in by.
@pytest.mark.parametrize("member, step, refused", [
    ("handle", {"username_field": "handle", "password_field": "word"}, True), ("Handle", {"username_field": "form.handle", "password_field": "word"}, True),
    ("word", {"username_field": "handle", "password_field": "word"}, True), ("note", {"username_field": "handle", "password_field": "word"}, False), ("note", None, False),
])
def test_a_seed_never_writes_the_field_its_own_step_signs_in_by(member, step, refused):
    assert profile.seed_is_login(member, step) is refused


def test_the_run_loop_refuses_a_seed_of_its_steps_own_user_name_field(world, tmp_path):
    step = dict(CUSTOMER["signin"], username_field="handle")
    signed, public = signed_scope(tmp_path, dict(CUSTOMER, signin=step), dict(OWNER, signin=copy.deepcopy(step)), name="handle")
    result = run.execute(dict(copy.deepcopy(SEED), inputs=dict(SEED["inputs"], seed_field="handle")), signed, public, dry_run=True)
    assert result.status == "refused" and any(run.SEED_IS_LOGIN in r for r in result.reasons), result.reasons


def test_the_count_goes_by_the_order_calls_ended_in(world):
    # A good login that started second does not wipe out a refusal that ended last, nor one still running after it.
    def started(seq):
        return {"seq": seq, "kind": audit.CALL_STARTED, "data": {"credential_key_ids": ["k"]}}

    def ended(seq, start, word):
        return {"seq": seq, "kind": "call", "data": {"start_entry": start, "status": "done", "sign_ins": {"k": word}}}

    assert accounts.failed_in_a_row([started(1), started(2), ended(3, 2, "in"), ended(4, 1, "refused")], "k") == 1
    assert accounts.failed_in_a_row([started(1), started(2), ended(3, 1, "refused"), ended(4, 2, "in")], "k") == 0
    # A call that never ended counts, until one that started after it shows a login.
    assert accounts.failed_in_a_row([started(1), ended(2, 1, "in"), started(3)], "k") == 1
    assert accounts.failed_in_a_row([started(1), started(2), ended(3, 2, "in")], "k") == 0
    # A closing entry that says nothing of its sign-ins, a withheld output's, counts where it ended.
    assert accounts.failed_in_a_row([started(1), {"seq": 2, "kind": "call", "data": {"start_entry": 1}}], "k") == 1


def test_a_sign_in_that_works_starts_the_count_again(world):
    results = _tries(world, "login_refused", None, "login_refused", None, "no_session")
    assert [r.status for r in results] == ["failed", "done", "failed", "done", "failed"]
    assert [_entry(r)["sign_ins"] for r in results[:2]] == [{world.key_id: accounts.REFUSED}, {world.key_id: accounts.IN}]
    assert accounts.failed_in_a_row(audit.read(ENGAGEMENT), world.key_id) == 1


@pytest.mark.parametrize("limit", [2, 4])
def test_the_signed_scope_says_how_many(world, tmp_path, limit):
    world.signed, world.public = signed_scope(tmp_path, dict(CUSTOMER, lockout_after=limit), ADMIN, name="limit")
    results = _tries(world, *["login_refused"] * (limit - 1), None)
    assert [r.status for r in results] == ["failed"] * (limit - 1) + ["refused"]
    assert f"locks at {limit} (lockout_after)" in results[-1].reasons[0]


def test_a_new_password_starts_the_count_again_and_the_old_one_never_does(world):
    _tries(world, "login_refused", "login_refused")
    accounts.remove(ENGAGEMENT, "customer", world.signed)
    accounts.add(ENGAGEMENT, "customer", bytearray(world.secret), world.signed)
    (again,) = _tries(world, None, start=3)
    assert again.status == "done", again.reasons
    assert accounts.failed_in_a_row(audit.read(ENGAGEMENT), world.key_id) == 2


def test_a_start_with_no_end_counts_and_a_count_reached_while_a_call_waits_is_refused_at_its_commit(world):
    # Two calls opened the password before either started: the second meets the count under the commit's lock.
    entries = [{"seq": 5, "kind": audit.CALL_STARTED, "data": {"credential_key_ids": [world.key_id]}},
               {"seq": 6, "kind": audit.CALL_STARTED, "data": {"credential_key_ids": ["f" * 16]}},
               {"seq": 7, "kind": audit.CALL_STARTED, "data": {"credential_key_ids": [world.key_id]}}]
    assert accounts.failed_in_a_row(entries, world.key_id) == 2
    live = [e for e in audit.read(ENGAGEMENT)]
    assert accounts.gone_at_commit(ENGAGEMENT, "customer", world.signed, world.key_id, live) is None
    assert LOCKED in accounts.gone_at_commit(ENGAGEMENT, "customer", world.signed, world.key_id, [*live, *entries])
    # An outcome that names another password alone says this one was not sent.
    told = {"seq": 9, "kind": "call", "data": {"start_entry": 7, "sign_ins": {"f" * 16: accounts.REFUSED}}}
    assert accounts.failed_in_a_row([*entries, told], world.key_id) == 1


@pytest.mark.parametrize("record, want", [
    ({"owner_signin_status": 401, "error": "login_refused"}, {"o": "refused"}),
    ({"owner_signin_status": 200, "actor_signin_status": 403, "error": "login_refused"}, {"o": "unproven", "a": "refused"}),
    ({"owner_signin_status": 200, "error": "no_session"}, {"o": "no_session"}),
    # The count does not read which session the check refused, so both passwords count a try.
    ({"owner_signin_status": 200, "actor_signin_status": 200, "error": "check_refused"}, {"o": "unproven", "a": "unknown"}),
    ({"owner_signin_status": 200, "error": "refused"}, {"o": "unproven"}),
    ({"owner_signin_status": 200, "error": "timeout"}, {"o": "unknown", "a": "unknown"}),
    ({"owner_signin_status": 200, "actor_signin_status": 200, "rounds": []}, {"o": "session", "a": "session"}),
    ({"error": "refused"}, {}), ({"error": "timeout"}, {"o": "unknown"}), ({"error": "fault"}, {"o": "unknown", "a": "unknown"}),
    ({"owner_signin_status": 200, "actor_signin_status": 200, "rounds": [], "error": "timeout"}, {"o": "unproven", "a": "unproven"}),
    ({"owner_signin_status": 200, "actor_signin_status": 200, "canary_sha256": "c" * 64, "error": "timeout"}, {"o": "unproven", "a": "unproven"}),
])
def test_a_two_account_line_says_how_each_password_fared(record, want):
    keys = ("owner_signin_status", "actor_signin_status", "rounds", "error")
    assert accounts.outcomes({**dict.fromkeys(keys), **record}, "a", "o") == want


def test_a_refused_owner_stops_the_next_swap_and_leaves_the_accounts_own_count_alone(swap_world):
    w = swap_world
    w.fake.answers["signin.swap"] = lambda r: swap_line("login_refused")
    results = [w.run(w.swap(run_id=f"w{n}")) for n in range(3)]
    assert [r.status for r in results] == ["failed", "failed", "refused"] and LOCKED in results[2].reasons[0]
    assert "the call's owner account" in results[2].reasons[0]
    entries = audit.read(ENGAGEMENT)
    assert (accounts.failed_in_a_row(entries, w.owner_key_id), accounts.failed_in_a_row(entries, w.key_id)) == (2, 0)


# (3): seed writes, so the members that sign in, get mail or grant a right are never written, and its signer reads that it
# writes, where. Failed before: any member name was taken and the line a person signs said the call reads.
@pytest.mark.parametrize("member", ["password", "passwordHash", "user_password", "PASSWORD", "login", "lastLogin", "email", "userEmail", "role", "roleId",
                                    "isAdmin", "admin", "pwd", "api_token", "permissions", "passcode", "userpass", "apikey", "accesstoken",
                                    "credentials", "userid", "securityAnswer", "recovery_code", "mobile", "is_superuser", "is_staff", "access_level", "acl"])
def test_a_seed_never_writes_a_member_that_signs_in_or_grants(member):
    prof = profile.load("web", "signin", catalog_profile="seed")
    assert prof.values(dict(SEED["inputs"]))["seed_field"] == SEED_FIELD
    with pytest.raises(profile.ProfileError, match="a password, a login, an email address or a role"):
        prof.values(dict(SEED["inputs"], seed_field=member))


@pytest.mark.parametrize("member", ["knight_seed", "note", "title", "parole_date", "description", "nickname", "shipping_line2"])
def test_a_seed_may_write_a_plain_member(member):
    assert profile.load("web", "signin", catalog_profile="seed").values(dict(SEED["inputs"], seed_field=member))["seed_field"] == member


def test_the_line_a_person_signs_says_that_a_seed_writes_and_where():
    fields = {"lane": "web", "tool": "signin", "target": "juice-shop.lab.test", "account": "customer", "owner_account": "owner", "run_id": "s1",
              "engagement": ENGAGEMENT, "args_sha256": "a" * 64, "exec_sha256": "e" * 64, "expires": "2026-12-23T00:00:00Z"}
    said = approval.summary({**fields, "profile": "seed"}, call=copy.deepcopy(SEED))
    assert f"THIS CALL WRITES a random canary into member {SEED_FIELD} of {OBJECT_PATH} with one PATCH" in said
    assert "does not put the old value back" in said and "as account customer, reading what account owner owns" in said
    # A path or a member out of its form is never repeated, and no other profile's line changes.
    odd = approval.summary({**fields, "profile": "seed"}, call=dict(SEED, inputs={"object": "x y\n", "seed_field": "a b"}))
    assert "a member out of its form of an object out of its form" in odd and "x y" not in odd
    assert "WRITES" not in approval.summary({**fields, "profile": "swap"}, call=copy.deepcopy(SWAP))


def test_a_batch_line_says_that_a_seed_writes_and_where():
    from knight import batch

    item = {"rank": 1, "lane": "web", "tool": "signin", "profile": "seed", "target": "juice-shop.lab.test", "account": "customer", "owner_account": "owner"}
    doc = {"plan_sha256": "a" * 64, "plan_entry": 1, "run_id": "s1", "engagement": ENGAGEMENT, "expires": "2026-12-23T00:00:00Z"}
    said = batch.summary({**doc, "items": [item]}, {1: copy.deepcopy(SEED)})
    assert f"owner owns, and THIS CALL WRITES a random canary into member {SEED_FIELD} of {OBJECT_PATH} with one PATCH" in said
    assert "WRITES" not in batch.summary({**doc, "items": [dict(item, profile="swap")]}, {1: copy.deepcopy(SEED)})


# --- The signed access_control list binds the run loop ------------------------------------------
# A swap reads only an object the signed scope lists for it: its folded target, scheme, port, object, marker, account
# and owner_account must match one access_control item exactly, and a scope with no list allows no swap. Each test
# below failed before: an approved swap could read any object with any listed pair of accounts.

ITEM = {"target": "juice-shop.lab.test", "scheme": "http", "port": 3000, "path": OBJECT_PATH, "account": "customer",
        "owner_account": "owner", "marker": MARKER}
assert ITEM == item_of(SWAP)


def listed_swap_scope(*items) -> dict:
    return {"accounts": [CUSTOMER, OWNER], "access_control": [dict(i) for i in items]}


def test_a_swap_the_signed_list_names_fills_its_slots():
    assert run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, listed_swap_scope(ITEM))["account.path"] == "/rest/user/login"
    # Spelled as scope matching folds a target, the item still names the call's.
    assert run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, listed_swap_scope(dict(ITEM, target="Juice-Shop.lab.test.")))


@pytest.mark.parametrize("call_change", [
    {"inputs": dict(SWAP["inputs"], object="/api/notes/2")},
    {"account": "owner", "owner_account": "customer"},
    {"inputs": dict(SWAP["inputs"], marker="knight-lab-order-of-owner")},
], ids=["another-object", "accounts-swapped", "another-marker"])
def test_a_swap_the_signed_list_does_not_name_is_refused(call_change):
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(swap_profile(), dict(copy.deepcopy(SWAP), **call_change), 3000, listed_swap_scope(ITEM))
    assert str(refused.value) == run.ACCESS_UNLISTED


@pytest.mark.parametrize("scope_doc", [{"accounts": [CUSTOMER, OWNER]}, listed_swap_scope()], ids=["no-list", "empty-list"])
def test_a_scope_with_no_access_control_allows_no_swap(scope_doc):
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(swap_profile(), copy.deepcopy(SWAP), 3000, scope_doc)
    assert str(refused.value) == run.ACCESS_UNLISTED


def test_an_item_removed_by_signing_again_leaves_the_old_approval_nothing_to_read(world, tmp_path):
    # Signed with the item, approved; signed again without it under the same key; the old approval is refused before
    # the gate and before any password is opened.
    path = tmp_path / "listed.yaml"
    doc = accounts_doc(CUSTOMER, OWNER)
    doc["scope"]["knowledge"] = {"level": "gray_box"}
    doc["scope"]["access_control"] = [dict(ITEM)]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "listed.key", tmp_path / "listed.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    with_item = scope.verify(path, public)
    dry = run.execute(copy.deepcopy(SWAP), with_item, public, dry_run=True)
    assert dry.status == "dry_run", dry.reasons
    old = approval.sign(dry.call, with_item["operator"], private)
    doc["scope"]["access_control"] = []
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, private)
    without = scope.verify(path, public)
    world.events.clear()
    refused = run.execute(copy.deepcopy(SWAP), without, public, approval_doc=old)
    assert (refused.status, refused.reasons) == ("refused", [run.ACCESS_UNLISTED])
    assert world.opened == [] and "gate" not in world.events


@pytest.mark.parametrize("junk", [["x"], [{"target": 5}], [{"target": "j\u00fcice-shop.lab.test"}], [{"target": "fe80::1%eth0"}],
                                  [None, {"target": "j\u00fcice-shop.lab.test"}]],
                         ids=["not-a-mapping", "target-not-text", "target-non-ascii", "target-ipv6-zone", "both"])
def test_access_check_passes_over_items_it_cannot_read_and_still_finds_the_one(junk):
    # Found by mutation testing: an item that is not a mapping, whose target is not text, or whose target does not
    # fold matches nothing and stops nothing; the listed item after it still matches.
    run.access_check(copy.deepcopy(SWAP), {"access_control": [*junk, dict(ITEM)]})
    with pytest.raises(profile.ProfileError) as refused:
        run.access_check(copy.deepcopy(SWAP), {"access_control": list(junk)})
    assert str(refused.value) == run.ACCESS_UNLISTED


def test_access_check_refuses_a_call_whose_target_does_not_fold():
    with pytest.raises(profile.ProfileError) as refused:
        run.access_check(dict(copy.deepcopy(SWAP), target="j\u00fcice-shop.lab.test"), {"access_control": [dict(ITEM)]})
    assert str(refused.value) == run.ACCESS_UNLISTED


# --- The run loop holds http to the lab itself ----------------------------------------------------
# Failed before the fix: access_check compared the call with the list alone, so a listed http item off the lab (one a
# scope signed before access_control_problem refused it) let a hand-written approved swap send two passwords in clear.


@pytest.mark.parametrize("target", ["shop.example.test", "Shop.Example.Test.", "juice-shop.lab.test.example.test"])
def test_a_listed_swap_over_http_off_the_lab_is_refused_by_the_run_loop(target):
    call = dict(copy.deepcopy(SWAP), target=target)
    with pytest.raises(profile.ProfileError) as refused:
        run.access_check(call, {"access_control": [dict(ITEM, target=target)]})
    assert str(refused.value) == run.ACCESS_HTTP_OFF_LAB
    # The same call over https is judged by the list alone.
    https = dict(call, inputs=dict(call["inputs"], scheme="https"))
    run.access_check(https, {"access_control": [dict(ITEM, target=target, scheme="https")]})


def test_a_listed_swap_over_http_on_the_lab_still_passes():
    run.access_check(copy.deepcopy(SWAP), {"access_control": [dict(ITEM)]})
    run.access_check(dict(copy.deepcopy(SWAP), target="Juice-Shop.lab.test."), {"access_control": [dict(ITEM)]})


# --- A sign-in whose road off the lab fails after its password went out ------------------------------------------
# The net relay carries a call off the lab. When it ends early, passes the call's deadline, or by its own counts carried
# nothing, the run loop fails the call without reading the tool's line, so nobody knows how the password fared. It counts
# as a failed sign-in: that count is all that stops Knight one try before the client's account locks.
CARRIED = {"connections": 1, "refused": 0, "failed": 0, "local": 0}
ROADS = {
    "the relay ended early": ({"ended": "exit 1"}, {}),
    "the deadline passed": ({"expired": True}, {}),
    "nothing reached the relay": ({}, {"connections": 0, "refused": 0, "failed": 0, "local": 0}),
    "every connection was over the relay's cap": ({}, {"connections": 0, "refused": 2, "failed": 0, "local": 0}),
    "every dial failed on this machine": ({}, {"connections": 0, "refused": 0, "failed": 1, "local": 1}),
    "the relay's counts were never read": ({}, {}),
}


def _road(monkeypatch, ends=None, counts=None, opens=True):
    """Every call goes over a road off the lab: the real through_route and its real call site, with the relay stood in. The
    road ends as `ends` and `counts` say once the tool has returned, or never opens. knight-net has a generation of its own,
    its two marks stood in, as test_run's _a_generation gives it: on macOS route_waits refuses every road
    without one, a wall that test_run holds, and conftest hands every test None. On a real Mac a second password call on one
    generation is refused before its road (run.TOUCHED_REFUSAL, which test_run holds too), so the tests here that sign in more
    than once count tries along a path that a Mac never walks past the first."""
    real = getattr(run.through_route, "real", run.through_route)

    class Proc:
        pid = 4242

    def open_route(*a, **k):
        if not opens:
            raise daemons.RouteError("the net relay did not start", failure.INFRA_TRANSIENT)
        return daemons.NetRoute(Proc(), 1.0, turned=True)

    def close_route(route, deadline=None):
        for name, value in (ends or {}).items():
            setattr(route, name, value)
        return dict(CARRIED if counts is None else counts), []

    def through(routed, engagement, address, port, *a, **k):
        return real(True, engagement, address, port if type(port) is int else 443, *a, **k)

    through.real = real
    monkeypatch.setattr(run, "net_generation", lambda: "0123456789abcdef0123456789abcdef")
    monkeypatch.setattr(run, "mark_generation_spent", lambda generation, why: None)
    monkeypatch.setattr(run, "mark_generation_touched", lambda why: None)
    monkeypatch.setattr(daemons, "open_route", open_route)
    monkeypatch.setattr(daemons, "close_route", close_route)
    monkeypatch.setattr(run, "through_route", through)


def _sent(w):
    """How many times the tool was handed its password."""
    return len([t for t in _tools(w.fake) if t.tool_box is not None and t.key_stdin])


def test_a_sign_in_over_a_road_that_holds_is_done_and_counts_nothing(world, monkeypatch):
    # The control: the same stand-in road, and it carried the call.
    _road(monkeypatch)
    (result,) = _tries(world, None)
    assert result.status == "done" and _sent(world) == 1, (result.reasons, result.detail)
    entries = audit.read(ENGAGEMENT)
    assert accounts.failed_in_a_row(entries, world.key_id) == 0 and accounts.shown(entries, world.key_id)


@pytest.mark.parametrize("road", list(ROADS))
def test_a_sign_in_whose_road_failed_after_the_password_went_out_counts_as_a_failed_try(world, monkeypatch, road):
    _road(monkeypatch, *ROADS[road])
    # The tool's own line says that it signed in. It came over a road that failed, so nothing of it is believed or kept.
    (result,) = _tries(world, None)
    assert result.status == "failed" and _sent(world) == 1, (result.status, result.reasons)
    entry = _entry(result)
    entries = audit.read(ENGAGEMENT)
    [start] = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    assert entry["start_entry"] == start["seq"] and start["data"]["credential_key_ids"] == [world.key_id]
    assert (entry["account"], entry["credential_key_id"]) == ("customer", world.key_id) and "sign_ins" not in entry
    assert accounts.failed_in_a_row(entries, world.key_id) == 1 and not accounts.shown(entries, world.key_id)
    kept = json.dumps(entries) + json.dumps(sealed.body(result.record))
    assert world.password.decode() not in kept and world.session.decode() not in kept
    assert hashlib.sha256(world.session).hexdigest() not in kept


# The two ways filed as a stop and not as a failure. A stop is where Knight says in other cases that a password
# was not sent, so a word of that kind written here would go unseen: the reader planted it and the tests above stayed green.
def _stopped_and_counted(w, result):
    assert result.status == "halted" and result.failure_class == failure.POLICY and _sent(w) == 1, (result.status, result.reasons)
    entries = audit.read(ENGAGEMENT)
    [start] = [e for e in entries if e["kind"] == audit.CALL_STARTED]
    entry = _entry(result)
    assert entry["start_entry"] == start["seq"] and "sign_ins" not in entry
    assert accounts.failed_in_a_row(entries, w.key_id) == 1 and not accounts.shown(entries, w.key_id)


def test_a_sign_in_cut_by_the_end_of_the_window_counts_as_a_failed_try(world, monkeypatch):
    _road(monkeypatch, *ROADS["the deadline passed"])
    monkeypatch.setattr(run.commit, "window_bound", lambda *a, **k: True)
    (result,) = _tries(world, None)
    assert "the engagement window ended" in result.reasons[0], result.reasons
    _stopped_and_counted(world, result)


def test_a_sign_in_whose_relay_this_engagements_halt_ended_counts_as_a_failed_try(world, monkeypatch):
    from knight import netrelay

    _road(monkeypatch, {"ended": netrelay.SIGNALLED}, {})
    real, inner, closed = audit.halted, daemons.close_route, []
    monkeypatch.setattr(daemons, "close_route", lambda *a, **k: (closed.append(1), inner(*a, **k))[1])
    # The halt lands while the tool runs: nobody asks before it, and it stands from the moment the road closes.
    monkeypatch.setattr(audit, "halted", lambda engagement, *a, **k: True if closed else real(engagement, *a, **k))
    (result,) = _tries(world, None)
    monkeypatch.setattr(audit, "halted", real)
    assert "was halted while the tool ran" in result.reasons[0], result.reasons
    _stopped_and_counted(world, result)


def test_two_failed_roads_stop_the_third_sign_in_before_its_password_is_opened(world, monkeypatch):
    _road(monkeypatch, *ROADS["the deadline passed"])
    first, second = _tries(world, None, None)
    assert [r.status for r in (first, second)] == ["failed", "failed"] and len(world.opened) == 2
    _road(monkeypatch)  # the road is whole again, and the account is still two tries down
    (third,) = _tries(world, None, start=3)
    assert (third.status, third.failure_class) == ("refused", failure.POLICY) and LOCKED in third.reasons[0], third.reasons
    assert len(world.opened) == 2 and _sent(world) == 2


def test_a_login_after_a_failed_road_starts_the_count_again(world, monkeypatch):
    _road(monkeypatch, *ROADS["the relay ended early"])
    _tries(world, None)
    _road(monkeypatch)
    (again,) = _tries(world, None, start=2)
    assert again.status == "done" and accounts.failed_in_a_row(audit.read(ENGAGEMENT), world.key_id) == 0, again.reasons


def test_a_road_that_never_opened_sent_no_password_and_counts_nothing(world, monkeypatch):
    # Knight's own fault, before the tool had anything: three of them must not shut the client's account out.
    _road(monkeypatch, opens=False)
    results = _tries(world, None, None, None)
    assert all(r.status != "done" and LOCKED not in " ".join(r.reasons) for r in results) and _sent(world) == 0, [r.reasons for r in results]
    assert accounts.failed_in_a_row(audit.read(ENGAGEMENT), world.key_id) == 0
    _road(monkeypatch)
    (after,) = _tries(world, None, start=4)
    assert after.status == "done", after.reasons


def test_a_failed_road_counts_against_both_accounts_of_a_two_account_read(swap_world, monkeypatch):
    w = swap_world
    _road(monkeypatch, *ROADS["the deadline passed"])
    result = w.run(w.swap(run_id="w1"))
    assert result.status == "failed", result.reasons
    entries = audit.read(ENGAGEMENT)
    assert "sign_ins" not in _entry(result)
    assert (accounts.failed_in_a_row(entries, w.owner_key_id), accounts.failed_in_a_row(entries, w.key_id)) == (1, 1)


def test_a_failed_road_leaves_the_count_of_an_account_the_call_does_not_name_alone(swap_world, monkeypatch):
    w = swap_world
    _road(monkeypatch, *ROADS["the relay ended early"])
    (result,) = _tries(w, None)
    assert result.status == "failed", result.reasons
    entries = audit.read(ENGAGEMENT)
    assert (accounts.failed_in_a_row(entries, w.key_id), accounts.failed_in_a_row(entries, w.owner_key_id)) == (1, 0)


def test_limitations_says_that_a_failed_road_uses_up_a_count():
    from pathlib import Path

    text = (Path(__file__).resolve().parents[1] / "docs/engineering/known-gaps.md").read_text(encoding="utf-8")
    [row] = [line for line in text.splitlines() if line.startswith("| Knight counts failed sign-ins inside one engagement alone |")]
    assert "a road off the lab that failed" in row and "can use up a count with no password sent, on both accounts of a two-account read" in row
