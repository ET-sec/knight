"""`knight account key add`, `list` and `remove`, and accounts.add, accounts.remove and accounts.resolve: one test
account's password sealed in the engagement's tool key store under `acct-<credential_ref>`.

The store is the one `knight osint key` and `knight mcp key` keep keys in (records.write_tool_key and the three
functions beside it), and the chain's `tool_key` entries name the source and the key id alone. Each test here failed
before this commit: there was no `knight account` command and no accounts.add, accounts.remove or accounts.resolve.
Every secret is a canary made at random for the test.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
import resource
import secrets
import shutil
import sys
import urllib.parse
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

import sealed
from knight import accounts, audit, broker, cli, close, doctor, keystore, naming, osint, records, scope
from test_osint_keys import BROKER, _never_getpass, _Stdin, descriptor
from test_scope import ADMIN, CUSTOMER, accounts_doc

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ENGAGEMENT = "lab-001"
OTHER_ENGAGEMENT = "lab-002"
CUSTOMER_SOURCE = "acct-" + CUSTOMER["credential_ref"]
ADMIN_SOURCE = "acct-" + ADMIN["credential_ref"]
# What an API key may not hold and a test account's secret may, a space among them.
KEPT_BYTES = (b'"', b"\\", b"<", b">", b"&", b"'", b"+", b"[", b"]", b" ")
REFUSED_BYTES = (b"\x00", b"\n", b"\t", b"\x7f", b"\xe9")


def canary() -> bytes:
    """A `<user name>:<password>` secret whose password half is made at random."""
    return b"customer@example.test:lab-canary-" + secrets.token_hex(16).encode("ascii")


def account_sha256(account_id: str, target: str) -> str:
    """The SHA-256 an `added` entry binds an account's password to: its id and its target as scope matching spells it."""
    return hashlib.sha256(json.dumps([account_id, naming.canonical_target(target)], separators=(",", ":")).encode()).hexdigest()


CUSTOMER_SHA256 = account_sha256("customer", CUSTOMER["target"])


def forms(secret: bytes) -> list[bytes]:
    """The canary as it would show if a writer leaked it: its raw bytes, percent-encoded, and base64 in both alphabets."""
    return [secret, urllib.parse.quote_from_bytes(secret, safe="").encode("ascii"), base64.b64encode(secret),
            base64.urlsafe_b64encode(secret), base64.b64encode(secret).rstrip(b"=")]


def leaked(secret: bytes, *texts: str | bytes) -> list[str]:
    """Where any form of `secret` shows: each text given that holds one, and each file under the Knight home."""
    found = []
    for n, text in enumerate(texts):
        raw = text.encode("utf-8") if isinstance(text, str) else text
        found += [f"text {n}" for form in forms(secret) if form in raw]
    home = records.home()
    for path in sorted(p for p in home.rglob("*") if p.is_file()) if home.exists() else []:
        data = path.read_bytes()
        found += [str(path) for form in forms(secret) if form in data]
    return found


@pytest.fixture
def signed(tmp_path):
    """The example scope with two test accounts, signed with a throwaway key: its path, its public key, the verified
    scope and the private key."""
    path = tmp_path / "lab.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(CUSTOMER, ADMIN)))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public), private


@pytest.fixture
def no_terminal(monkeypatch):
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    monkeypatch.setattr(getpass, "getpass", _never_getpass)


def add_argv(signed, account: str = "customer", *more: str) -> list[str]:
    path, public, _, _ = signed
    return ["account", "key", "add", "--scope", str(path), "--pub", str(public), "--account", account, *more]


def remove_argv(signed, account: str = "customer") -> list[str]:
    path, public, _, _ = signed
    return ["account", "key", "remove", "--scope", str(path), "--pub", str(public), "--account", account]


def key_entries(engagement: str = ENGAGEMENT) -> list[dict]:
    if not audit.chain_path(engagement).exists():
        return []
    return [e["data"] for e in audit.read(engagement) if e["kind"] == osint.TOOL_KEY_ENTRY]


def key_file(source: str = CUSTOMER_SOURCE, engagement: str = ENGAGEMENT) -> Path:
    return records.toolkeys_dir(engagement) / f"{source}.key"


def test_account_key_add_reads_the_descriptor_and_the_chain_holds_only_the_key_id(signed, no_terminal, capsys):
    secret = canary()
    fd = descriptor(secret + b"\n")
    assert cli.main(add_argv(signed, "customer", "--key-fd", str(fd))) == 0
    out, err = capsys.readouterr()
    # The command read the descriptor and closed it.
    with pytest.raises(OSError):
        os.fstat(fd)
    (entry,) = [e for e in audit.read(ENGAGEMENT) if e["data"].get("source") == CUSTOMER_SOURCE]
    key_id = entry["data"]["key_id"]
    assert entry["kind"] == osint.TOOL_KEY_ENTRY == accounts.TOOL_KEY_ENTRY
    assert entry["data"] == {"op": "added", "source": CUSTOMER_SOURCE, "key_id": key_id, "replaced": None,
                             "account_sha256": CUSTOMER_SHA256}
    assert records.KEY_ID.fullmatch(key_id)
    assert out.strip() == f"stored key {key_id} for account customer in {ENGAGEMENT}"
    # The canary is where it must be, under the id the chain names, so its absence below is no accident.
    assert records.open_tool_key(ENGAGEMENT, CUSTOMER_SOURCE) == (key_id, bytearray(secret))
    chain = audit.chain_path(ENGAGEMENT).read_bytes()
    assert leaked(secret, chain, out, err) == []
    # The entry names no role, target or field of the account beyond its source.
    assert CUSTOMER["target"] not in str(entry["data"]) and "password" not in str(entry["data"])
    assert set(entry["data"]) == {"op", "source", "key_id", "replaced", "account_sha256"}


def test_account_key_add_on_a_terminal_asks_for_the_accounts_password_with_echo_off(signed, monkeypatch, capsys):
    secret, asked = canary(), []

    def typed(prompt="Password: ", stream=None):
        asked.append(prompt)
        return secret.decode()

    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", typed)
    assert cli.main(add_argv(signed)) == 0
    out, err = capsys.readouterr()
    assert asked == ["<user name>:<password> for account customer (not shown): "]
    assert leaked(secret, out, err) == []


def test_an_account_the_scope_does_not_list_is_refused_with_nothing_written(signed, no_terminal, capsys):
    _, _, verified, _ = signed
    secret = canary()
    unlisted = "nobody-listed"
    fd = descriptor(secret)
    try:
        assert cli.main(add_argv(signed, unlisted, "--key-fd", str(fd))) == 2
        err = capsys.readouterr().err
        assert "lists no account" in err and unlisted not in err
        # Refused before the password was asked for: the descriptor was neither read nor closed.
        assert os.read(fd, 1024) == secret
    finally:
        os.close(fd)
    for call in (lambda: accounts.add(ENGAGEMENT, unlisted, bytearray(secret), verified),
                 lambda: accounts.remove(ENGAGEMENT, unlisted, verified),
                 lambda: accounts.resolve(ENGAGEMENT, unlisted, verified)):
        with pytest.raises(accounts.AccountError) as refused:
            call()
        assert ENGAGEMENT in str(refused.value) and unlisted not in str(refused.value)
    # Nothing was written: no chain, no key, no folder for the engagement's keys.
    assert not audit.chain_path(ENGAGEMENT).exists()
    assert not records.toolkeys_dir(ENGAGEMENT).exists()
    assert leaked(secret) == []


@pytest.mark.parametrize("char", REFUSED_BYTES, ids=["zero-byte", "line-feed", "tab", "delete", "past-ascii"])
def test_a_secret_the_store_refuses_is_refused_and_never_repeated(signed, no_terminal, capsys, char):
    _, _, verified, _ = signed
    base = canary()
    secret = base[:12] + char + base[12:]
    why = "a byte outside printable ASCII 0x20 to 0x7E"
    assert cli.main(add_argv(signed, "customer", "--key-fd", str(descriptor(secret)))) == 2
    err = capsys.readouterr().err
    assert why in err
    assert leaked(secret, err) == [] and base[12:].decode() not in err
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert why in str(refused.value) and leaked(secret, str(refused.value)) == []
    assert key_entries() == [] and not key_file().exists()


@pytest.mark.parametrize("refusal", ["refused byte", "store refuses"])
def test_account_key_add_zeroes_the_password_it_read_when_the_store_refuses_it(signed, no_terminal, monkeypatch, capsys,
                                                                               refusal):
    """The command's `finally` zeroes the bytearray it read from --key-fd once accounts.add refuses it: for a password
    with one of the refused bytes, and for any refusal accounts.add raises after the read."""
    base = canary()
    secret = base[:12] + b"\x01" + base[12:] if refusal == "refused byte" else base
    read, real_input = [], cli._tool_key_input

    def tool_key_input(*args, **kwargs):
        got = real_input(*args, **kwargs)
        read.append(got)
        return got

    def store_refuses(engagement, account_id, given, verified_scope, kind=accounts.PASSWORD):
        # The password reached the store whole before the refusal, so the zeroes below are the command's own.
        assert bytes(given) == secret
        raise accounts.AccountError(f"engagement {engagement} account {account_id}: nothing was stored")

    monkeypatch.setattr(cli, "_tool_key_input", tool_key_input)
    if refusal == "store refuses":
        monkeypatch.setattr(accounts, "add", store_refuses)
    assert cli.main(add_argv(signed, "customer", "--key-fd", str(descriptor(secret)))) == 2
    assert "nothing was stored" in capsys.readouterr().err
    (got,) = read
    assert len(got) == len(secret) and got == bytearray(len(secret))
    assert key_entries() == [] and not key_file().exists()


def test_the_same_secret_added_twice_is_refused(signed, monkeypatch):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    opened, compared = [], []
    real_open, real_compare = records.open_tool_key, accounts.hmac.compare_digest

    def open_tool_key(engagement, source):
        filed, key = real_open(engagement, source)
        opened.append(key)
        return filed, key

    def compare_digest(a, b):
        compared.append((bytes(a), bytes(b)))
        return real_compare(a, b)

    monkeypatch.setattr(records, "open_tool_key", open_tool_key)
    monkeypatch.setattr(accounts.hmac, "compare_digest", compare_digest)
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    reason = str(refused.value)
    assert "already keeps this password" in reason and key_id in reason and "customer" in reason
    assert leaked(secret, reason) == []
    # One entry, the same file: nothing was written.
    assert len(key_entries()) == 1 and records.tool_key_id(ENGAGEMENT, CUSTOMER_SOURCE) == key_id
    # The live secret was opened once, compared in constant time and left all zeroes.
    assert compared == [(secret, secret)]
    assert len(opened) == 1 and opened[0] == bytearray(len(secret))


def test_a_new_secret_replaces_the_old_and_the_entry_names_the_replaced_key_id(signed, monkeypatch):
    _, _, verified, _ = signed
    first, second = canary(), canary()
    first_id = accounts.add(ENGAGEMENT, "customer", bytearray(first), verified)
    opened = []
    real_open = records.open_tool_key

    def open_tool_key(engagement, source):
        filed, key = real_open(engagement, source)
        opened.append(key)
        return filed, key

    monkeypatch.setattr(records, "open_tool_key", open_tool_key)
    second_id = accounts.add(ENGAGEMENT, "customer", bytearray(second), verified)
    # The compare's copy of the first secret was zeroed on the path that goes on too.
    assert len(opened) == 1 and opened[0] == bytearray(len(first))
    monkeypatch.setattr(records, "open_tool_key", real_open)
    assert second_id != first_id
    assert key_entries() == [
        {"op": "added", "source": CUSTOMER_SOURCE, "key_id": first_id, "replaced": None, "account_sha256": CUSTOMER_SHA256},
        {"op": "added", "source": CUSTOMER_SOURCE, "key_id": second_id, "replaced": first_id, "account_sha256": CUSTOMER_SHA256},
    ]
    credential = accounts.resolve(ENGAGEMENT, "customer", verified)
    try:
        assert (credential.key_id, bytes(credential.key)) == (second_id, second)
    finally:
        credential.zero()
    assert leaked(first) == [] and leaked(second) == []


def test_resolve_returns_a_credential_whose_repr_names_only_the_key_id(signed):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    credential = accounts.resolve(ENGAGEMENT, "customer", verified)
    try:
        assert type(credential) is broker.Credential
        assert isinstance(credential.key, bytearray) and bytes(credential.key) == secret
        assert credential.key_id == key_id
        assert repr(credential) == str(credential) == f"Credential({key_id}, withheld)"
        assert leaked(secret, repr(credential), str(credential), f"{credential}") == []
    finally:
        credential.zero()
    assert credential.key == bytearray(len(secret))


def test_resolve_refuses_a_file_whose_key_id_the_chain_does_not_name(signed, monkeypatch):
    _, _, verified, _ = signed
    secret, stray = canary(), canary()
    said = []
    # No password stored at all.
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, "customer", verified)
    said.append(str(refused.value))
    assert "keeps no password" in said[-1]
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    # A file the store's own writer put there with no entry: the chain names the first key id, the file another.
    stray_id = records.write_tool_key(ENGAGEMENT, CUSTOMER_SOURCE, stray)
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, "customer", verified)
    said.append(str(refused.value))
    assert key_id in said[-1] and stray_id in said[-1]
    # The chain names a key id and no file holds it.
    records.remove_tool_key(ENGAGEMENT, CUSTOMER_SOURCE)
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, "customer", verified)
    said.append(str(refused.value))
    assert key_id in said[-1] and "no key file holds it" in said[-1]
    # A file whose head names the chain's key id and which opens as another: refused, and the opened copy zeroed.
    accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    live = records.tool_key_id(ENGAGEMENT, CUSTOMER_SOURCE)
    opened = []
    real_open = records.open_tool_key

    def open_as_another(engagement, source):
        _, key = real_open(engagement, source)
        opened.append(key)
        return "0" * 16, key

    monkeypatch.setattr(records, "open_tool_key", open_as_another)
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, "customer", verified)
    said.append(str(refused.value))
    assert live in said[-1] and "0" * 16 in said[-1]
    assert len(opened) == 1 and opened[0] == bytearray(len(secret))
    for text in said:
        assert f"engagement {ENGAGEMENT}" in text and "account customer" in text, text
        assert leaked(secret, text) == [] and leaked(stray, text) == []


def test_a_sealed_account_file_never_opens_as_another_account_or_another_engagement(signed):
    _, _, verified, _ = signed
    customer, admin, there = canary(), canary(), canary()
    customer_id = accounts.add(ENGAGEMENT, "customer", bytearray(customer), verified)
    admin_id = accounts.add(ENGAGEMENT, "admin", bytearray(admin), verified)
    blob = key_file(CUSTOMER_SOURCE).read_bytes()
    said = []
    # The customer's file copied onto the admin's: the chain names the admin's key id, so it is refused unopened.
    shutil.copyfile(key_file(CUSTOMER_SOURCE), key_file(ADMIN_SOURCE))
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, "admin", verified)
    said.append(str(refused.value))
    assert admin_id in said[-1] and customer_id in said[-1] and "account admin" in said[-1]
    # And the seal itself binds the source: the copied file does not open as the admin's.
    with pytest.raises(records.RecordError, match="does not open") as refused:
        records.open_tool_key(ENGAGEMENT, ADMIN_SOURCE)
    said.append(str(refused.value))
    # The same file copied into another engagement, whose chain names a key of its own for the account.
    other = dict(verified, engagement=OTHER_ENGAGEMENT)
    there_id = accounts.add(OTHER_ENGAGEMENT, "customer", bytearray(there), other)
    shutil.copyfile(key_file(CUSTOMER_SOURCE), key_file(CUSTOMER_SOURCE, OTHER_ENGAGEMENT))
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(OTHER_ENGAGEMENT, "customer", other)
    said.append(str(refused.value))
    assert there_id in said[-1] and customer_id in said[-1] and OTHER_ENGAGEMENT in said[-1]
    with pytest.raises(records.RecordError, match="does not open") as refused:
        records.open_tool_key(OTHER_ENGAGEMENT, CUSTOMER_SOURCE)
    said.append(str(refused.value))
    # A scope for one engagement resolves no account of another.
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(OTHER_ENGAGEMENT, "customer", verified)
    said.append(str(refused.value))
    assert OTHER_ENGAGEMENT in said[-1] and ENGAGEMENT in said[-1]
    # The customer's own file still opens as itself.
    credential = accounts.resolve(ENGAGEMENT, "customer", verified)
    try:
        assert (credential.key_id, bytes(credential.key)) == (customer_id, customer)
    finally:
        credential.zero()
    sealed_part = blob.split(b"\n", 1)[1]
    for text in said:
        for secret in (customer, admin, there):
            assert leaked(secret, text) == []
        assert sealed_part.hex() not in text and base64.b64encode(sealed_part).decode() not in text


def test_remove_writes_a_removed_entry_and_resolve_then_refuses(signed, no_terminal, capsys):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert cli.main(remove_argv(signed)) == 0
    out = capsys.readouterr().out
    assert out.strip() == f"removed key {key_id} for account customer from {ENGAGEMENT}"
    assert not key_file().exists()
    assert key_entries()[-1] == {"op": "removed", "source": CUSTOMER_SOURCE, "key_id": key_id}
    assert osint.stored_keys(ENGAGEMENT) == {}
    with pytest.raises(accounts.AccountError, match="keeps no password") as refused:
        accounts.resolve(ENGAGEMENT, "customer", verified)
    assert "account customer" in str(refused.value)
    # Removing again finds nothing: refused, and the chain gains nothing.
    assert cli.main(remove_argv(signed)) == 2
    assert "keeps no password" in capsys.readouterr().err
    assert len(key_entries()) == 2
    # A scope for another engagement removes nothing.
    accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    with pytest.raises(accounts.AccountError):
        accounts.remove(ENGAGEMENT, "customer", dict(verified, engagement=OTHER_ENGAGEMENT))
    assert key_file().exists() and len(key_entries()) == 3
    assert leaked(secret, out) == []


def _close(signed):
    _, public, verified, private = signed
    sealed.key(ENGAGEMENT, verified)
    audit.halt(ENGAGEMENT, "the test is over", "operator")
    close.close(ENGAGEMENT, verified["operator"], private, public, verified_scope=verified)


def test_a_closed_engagement_takes_no_account_secret(signed, idle_daemons, no_terminal, capsys):
    _, _, verified, _ = signed
    secret = canary()
    _close(signed)
    before = key_entries()
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert "closed" in str(refused.value) and leaked(secret, str(refused.value)) == []
    with pytest.raises(accounts.AccountError, match="closed"):
        accounts.remove(ENGAGEMENT, "customer", verified)
    assert cli.main(add_argv(signed, "customer", "--key-fd", str(descriptor(secret)))) == 2
    err = capsys.readouterr().err
    assert "closed" in err and leaked(secret, err) == []
    assert key_entries() == before == [] and not key_file().exists()


def test_osint_key_list_leaves_account_sources_out_and_account_key_list_names_them(signed, no_terminal, monkeypatch, capsys):
    monkeypatch.setattr(osint, "broker_map", lambda tool: dict(BROKER) if tool == "crtsh" else None)
    _, _, verified, _ = signed
    secret, osint_key = canary(), canary()
    account_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    crtsh = osint.add_key(ENGAGEMENT, "crtsh", bytearray(osint_key), verified)
    assert cli.main(["osint", "key", "list", ENGAGEMENT]) == 0
    listed = capsys.readouterr()
    assert listed.out.splitlines() == [f"crtsh  {crtsh}"]
    assert listed.err.splitlines() == [cli.ACCOUNTS_ELSEWHERE]
    assert "knight account key list" in cli.ACCOUNTS_ELSEWHERE
    assert cli.main(["account", "key", "list", ENGAGEMENT]) == 0
    listed_accounts = capsys.readouterr()
    assert listed_accounts.out.splitlines() == [f"{CUSTOMER_SOURCE}  {account_id}"]
    assert listed_accounts.err == ""
    for text in (listed.out, listed.err, listed_accounts.out):
        assert leaked(secret, text) == [] and leaked(osint_key, text) == []


def test_doctor_broker_keys_names_no_account_source(signed):
    _, _, verified, _ = signed
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    entries = audit.entries(ENGAGEMENT)
    key_id = osint.live_keys(entries)[CUSTOMER_SOURCE]
    added = osint.key_added_at(entries, CUSTOMER_SOURCE, key_id)
    assert added is not None
    # Long past any osint key's max age, the account source is still no keyed osint source, so nothing names it.
    late = added + timedelta(days=osint.KEY_MAX_AGE_DAYS + 400)
    problems = doctor._broker_problems(ENGAGEMENT, entries, late, {})
    assert [p for p in problems if CUSTOMER_SOURCE in p or key_id in p] == []
    row = doctor.broker_keys()
    assert row.status == doctor.OK, row.detail
    assert CUSTOMER_SOURCE not in row.detail


def test_a_sealed_account_secret_counts_as_sealed_state(signed):
    _, _, verified, _ = signed
    keystore.ensure(ENGAGEMENT, scope=verified)
    assert keystore.sealed_store_present(ENGAGEMENT) is False
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    assert keystore.sealed_store_present(ENGAGEMENT) is True


def test_a_closed_engagement_holds_no_account_file(signed, idle_daemons):
    _, _, verified, _ = signed
    customer, admin = canary(), canary()
    accounts.add(ENGAGEMENT, "customer", bytearray(customer), verified)
    accounts.add(ENGAGEMENT, "admin", bytearray(admin), verified)
    assert key_file(CUSTOMER_SOURCE).exists() and key_file(ADMIN_SOURCE).exists()
    _close(signed)
    assert not records.toolkeys_dir(ENGAGEMENT).exists()
    assert leaked(customer) == [] and leaked(admin) == []


def test_every_parser_under_knight_account_refuses_without_repeating_a_word(signed, no_terminal, capsys):
    secret = canary()
    word = secret.decode()
    for argv in (["account", word], ["account", "key", word], ["account", "key", "list", "lab-001", word],
                 add_argv(signed, "customer", "--key", word), add_argv(signed, "customer", word),
                 remove_argv(signed) + [word]):
        with pytest.raises(SystemExit) as stopped:
            cli.main(argv)
        assert stopped.value.code == 2
        captured = capsys.readouterr()
        assert leaked(secret, captured.out, captured.err) == [], argv
    assert key_entries() == []


# --- A password's form, its handle and the account it belongs to ---------------------------------------------------------------

FORM_REFUSALS = {
    "no colon": "the secret holds no colon, and it must be <user name>:<password>",
    "an empty user name": "the secret's user name, before its first colon, is empty",
    "a short password": "the secret's password, after its first colon, is shorter than 8 bytes",
}


def _form_secret(case: str) -> bytes:
    tail = secrets.token_hex(16).encode("ascii")
    return {"no colon": b"lab-canary-" + tail, "an empty user name": b":lab-canary-" + tail,
            "a short password": b"user-" + tail + b"@lab.test:ab1", "a seven-byte password": b"user-" + tail + b"@lab.test:abc1234"}[case]


# The tool splits the secret at its first colon, so accounts.add takes `<user name>:<password>` alone: a
# colon, a user name before it and a password of 8 bytes or more after it, refused in fixed words that quote nothing.
# Failed before: each was stored, and every sign-in then failed as bad_frame or sent a short password the output
# search could match by chance.
@pytest.mark.parametrize("case", [*FORM_REFUSALS, "a seven-byte password"])
def test_a_secret_out_of_the_user_name_and_password_form_is_refused_and_never_repeated(signed, no_terminal, capsys, case):
    _, _, verified, _ = signed
    secret = _form_secret(case)
    words = FORM_REFUSALS.get(case, FORM_REFUSALS["a short password"])
    want = f"engagement {ENGAGEMENT} account customer: the password is refused and nothing was stored: {words}"
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert str(refused.value) == want
    assert cli.main(add_argv(signed, "customer", "--key-fd", str(descriptor(secret)))) == 2
    err = capsys.readouterr().err
    assert words in err
    for half in secret.split(b":", 1):
        assert not half or half.decode() not in str(refused.value) + err
    assert leaked(secret, str(refused.value), err) == []
    assert key_entries() == [] and not key_file().exists()


def test_a_password_of_eight_bytes_after_the_first_colon_is_kept(signed):
    _, _, verified, _ = signed
    secret = b"user-" + secrets.token_hex(16).encode("ascii") + b"@lab.test:a:b45678"
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert records.open_tool_key(ENGAGEMENT, CUSTOMER_SOURCE) == (key_id, bytearray(secret))


def resign(signed, *entries, targets=None):
    """The signed fixture's scope written again with `entries` (and `targets`, when given) and signed with its key:
    the scope a later `knight scope sign` gives the engagement."""
    path, public, _, private = signed
    doc = accounts_doc(*entries)
    if targets is not None:
        doc["scope"]["targets"] = list(targets)
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, private)
    return scope.verify(path, public)


MOVED = "the audit chain's added entry for its key binds the credential to another account id, target or login name than the verified "


# The handle's entry moved to another target, or given to another account id, by a later signed
# scope. resolve refuses before the file is opened, so the password never reaches the new target. Failed before: the
# sealed file followed its handle and opened.
@pytest.mark.parametrize("moved", ["another target", "another id", "the target spelled another way"])
def test_a_password_whose_handle_a_later_scope_moves_is_never_opened(signed, monkeypatch, moved):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    two = [CUSTOMER["target"], "shop-two.lab.test"]
    if moved == "another target":
        later = resign(signed, dict(CUSTOMER, target="shop-two.lab.test"), ADMIN, targets=two)
        account_id = "customer"
    elif moved == "another id":
        later = resign(signed, dict(CUSTOMER, id="clerk"), ADMIN)
        account_id = "clerk"
    else:
        later = resign(signed, dict(CUSTOMER, target="Juice-Shop.lab.test."), ADMIN)
        account_id = "customer"
    if moved == "the target spelled another way":
        # One target as scope matching folds it: the same binding, so the file opens.
        credential = accounts.resolve(ENGAGEMENT, account_id, later)
        try:
            assert (credential.key_id, bytes(credential.key)) == (key_id, secret)
        finally:
            credential.zero()
        return
    monkeypatch.setattr(records, "open_tool_key", lambda *a, **k: pytest.fail("the sealed file was opened"))
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, account_id, later)
    reason = str(refused.value)
    assert reason == (f"engagement {ENGAGEMENT} account {account_id}: {MOVED}scope now gives it, so it is not used; add "
                      "the credential again with knight account key add")
    assert "shop-two" not in reason and "juice" not in reason and leaked(secret, reason) == []


# After a later scope moves the handle, resolve
# refuses the old binding and names knight account key add as the cure, and add of the same password must then write
# the new binding. Failed before: add refused the same secret as one the account already keeps, so the cure that
# resolve names could never be taken with the account's own password. The same binding and the same secret are still
# refused, as test_the_same_secret_added_twice_is_refused holds too.
@pytest.mark.parametrize("moved", ["another target", "another id", "unchanged"])
def test_the_same_password_added_after_its_handle_moved_writes_the_new_binding(signed, moved):
    _, _, verified, _ = signed
    secret = canary()
    first_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    if moved == "another target":
        later = resign(signed, dict(CUSTOMER, target="shop-two.lab.test"), ADMIN,
                       targets=[CUSTOMER["target"], "shop-two.lab.test"])
        account_id, bound = "customer", account_sha256("customer", "shop-two.lab.test")
    elif moved == "another id":
        later = resign(signed, dict(CUSTOMER, id="clerk"), ADMIN)
        account_id, bound = "clerk", account_sha256("clerk", CUSTOMER["target"])
    else:
        later = resign(signed, CUSTOMER, ADMIN)
        account_id, bound = "customer", CUSTOMER_SHA256
    if moved == "unchanged":
        with pytest.raises(accounts.AccountError) as refused:
            accounts.add(ENGAGEMENT, account_id, bytearray(secret), later)
        assert "already keeps this password" in str(refused.value) and leaked(secret, str(refused.value)) == []
        assert len(key_entries()) == 1 and records.tool_key_id(ENGAGEMENT, CUSTOMER_SOURCE) == first_id
        return
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, account_id, later)
    assert MOVED in str(refused.value)
    second_id = accounts.add(ENGAGEMENT, account_id, bytearray(secret), later)
    assert second_id != first_id
    assert key_entries() == [
        {"op": "added", "source": CUSTOMER_SOURCE, "key_id": first_id, "replaced": None, "account_sha256": CUSTOMER_SHA256},
        {"op": "added", "source": CUSTOMER_SOURCE, "key_id": second_id, "replaced": first_id, "account_sha256": bound},
    ]
    credential = accounts.resolve(ENGAGEMENT, account_id, later)
    try:
        assert (credential.key_id, bytes(credential.key)) == (second_id, secret)
    finally:
        credential.zero()
    # Bound again, the same secret under the same binding is refused once more.
    with pytest.raises(accounts.AccountError) as again:
        accounts.add(ENGAGEMENT, account_id, bytearray(secret), later)
    assert "already keeps this password" in str(again.value) and second_id in str(again.value)
    assert len(key_entries()) == 2 and leaked(secret) == []


# A later scope drops the account. Its password is removed by the sealed source the chain names
# live, as `knight account key list` prints it. Failed before: remove refused the id the scope no longer listed, so the
# password stayed sealed until close and came back into use when a scope listed the handle again.
def test_a_dropped_accounts_password_is_removed_by_its_source(signed, no_terminal, capsys):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    later = resign(signed, ADMIN)
    for gone in ("customer", "acct-juice-other", "acct-juice-admin"):
        # The dropped id, a source the chain never named, and a listed account's source that keeps no password.
        with pytest.raises(accounts.AccountError) as refused:
            accounts.remove(ENGAGEMENT, gone, later)
        assert gone not in str(refused.value) and ENGAGEMENT in str(refused.value)
    assert key_file().exists() and len(key_entries()) == 1
    assert cli.main(remove_argv(signed, CUSTOMER_SOURCE)) == 0
    out = capsys.readouterr().out
    assert out.strip() == f"removed key {key_id} for account {CUSTOMER_SOURCE} from {ENGAGEMENT}"
    assert not key_file().exists()
    assert key_entries()[-1] == {"op": "removed", "source": CUSTOMER_SOURCE, "key_id": key_id}
    # Removed once: the source is no longer live, so it is refused as any unlisted text is.
    with pytest.raises(accounts.AccountError):
        accounts.remove(ENGAGEMENT, CUSTOMER_SOURCE, later)
    assert len(key_entries()) == 2 and leaked(secret, out) == []


# --- A test for each guard it found untested. -----
# Each failed with its guard taken out of a scratch copy of accounts.py.


# _dropped takes a dropped account's sealed source only when it starts with the account source prefix, acct-, so a
# live source of another kind, an OSINT (open source intelligence) key, is never removed through knight account key
# remove. Failed with the prefix check out: remove took crtsh as a source the chain names live and removed its key.
def test_account_key_remove_refuses_a_live_source_that_is_not_an_accounts(signed, monkeypatch):
    monkeypatch.setattr(osint, "broker_map", lambda tool: dict(BROKER) if tool == "crtsh" else None)
    _, _, verified, _ = signed
    osint_key = canary()
    crtsh = osint.add_key(ENGAGEMENT, "crtsh", bytearray(osint_key), verified)
    with pytest.raises(accounts.AccountError) as refused:
        accounts.remove(ENGAGEMENT, "crtsh", verified)
    reason = str(refused.value)
    assert "lists no account by the id given" in reason and "crtsh" not in reason
    assert records.tool_key_id(ENGAGEMENT, "crtsh") == crtsh and osint.stored_keys(ENGAGEMENT) == {"crtsh": crtsh}
    assert [e["op"] for e in key_entries()] == ["added"] and leaked(osint_key, reason) == []


# _dropped reads the chain to learn whether the source is live; a chain it cannot read refuses in its own words, with
# nothing removed. Failed with that except out: the AuditError passed out of remove as itself.
def test_a_dropped_accounts_password_is_not_removed_when_the_chain_is_not_read(signed, monkeypatch):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    later = resign(signed, ADMIN)

    def unread(engagement):
        raise audit.AuditError("the chain is not read in this test")

    with monkeypatch.context() as m:
        m.setattr(accounts.audit, "entries", unread)
        with pytest.raises(accounts.AccountError) as refused:
            accounts.remove(ENGAGEMENT, CUSTOMER_SOURCE, later)
    assert str(refused.value) == (f"engagement {ENGAGEMENT}: no password is removed, as the audit chain is not read: the "
                                  "chain is not read in this test")
    assert records.tool_key_id(ENGAGEMENT, CUSTOMER_SOURCE) == key_id and len(key_entries()) == 1


# gone_at_commit names why the commit is refused when the account's sealed source cannot be named, as a reason it
# returns, never an exception out of the commit. Failed with that except out: the AccountError passed out.
@pytest.mark.parametrize("why", ["an id the scope does not list", "an engagement the scope does not name"])
def test_gone_at_commit_returns_the_reason_when_the_sealed_source_is_refused(signed, why):
    _, _, verified, _ = signed
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    entries = audit.entries(ENGAGEMENT)
    assert accounts.gone_at_commit(ENGAGEMENT, "customer", verified, key_id, entries) is None
    engagement, account_id = (ENGAGEMENT, "nobody") if why == "an id the scope does not list" else (OTHER_ENGAGEMENT, "customer")
    with pytest.raises(accounts.AccountError) as expected:
        accounts.sealed_source(engagement, account_id, verified)
    assert accounts.gone_at_commit(engagement, account_id, verified, key_id, entries) == str(expected.value)


# _bound refuses, in fixed words, an entry whose target spelling refuses, so add writes nothing and resolve opens
# nothing for it. scope.verify refuses such a target first, so a verified scope changed after it was read stands in.
# Failed with that except out: naming.GraphError passed out of add and resolve as itself.
def test_an_entry_whose_target_spelling_refuses_binds_no_password(signed):
    _, _, verified, _ = signed
    secret = canary()
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    changed = dict(verified, accounts=[dict(CUSTOMER, target="shöp.lab.test"), ADMIN])
    with pytest.raises(naming.GraphError):
        naming.canonical_target("shöp.lab.test")
    words = (f"engagement {ENGAGEMENT} account customer: its target cannot be spelled as scope matching spells it, so no "
             "password is bound to it")
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "customer", bytearray(canary()), changed)
    assert str(refused.value) == words
    assert len(key_entries()) == 1 and records.tool_key_id(ENGAGEMENT, CUSTOMER_SOURCE) == key_id
    with pytest.raises(accounts.AccountError) as refused:
        accounts.resolve(ENGAGEMENT, "customer", changed)
    assert str(refused.value) == words and leaked(secret, words) == []


# --- An account whose credential is an SSH key -------------
# The accounts row may name credential_kind ssh_key. Its sealed secret is `<user name>:<the key in
# base64url, one line>`, the key an unencrypted Ed25519 private key in OpenSSH form, checked once at add; check_key's
# rule does not move. The kind is bound in the added entry's account_sha256, and each reader opens its own kind alone.
# Each test here failed before: add and resolve took no kind, and nothing read a key.

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa  # noqa: E402

ATOMIC = {"id": "atomic", "target": "juice-shop.lab.test", "role": "tester", "credential_ref": "lab-atomic",
          "credential_kind": "ssh_key", "ssh_user": "atomic"}
ATOMIC_SOURCE = "acct-lab-atomic"


def openssh(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption())


def ssh_secret(pem: bytes | None = None, user: bytes = b"atomic") -> bytes:
    pem = openssh(ed25519.Ed25519PrivateKey.generate()) if pem is None else pem
    return user + b":" + base64.urlsafe_b64encode(pem).rstrip(b"=")


@pytest.fixture
def signed_ssh(tmp_path):
    """The example scope with a password account and an ssh_key account, signed: as `signed` gives it."""
    path = tmp_path / "lab.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(CUSTOMER, ATOMIC)))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public), private


def test_an_ssh_key_account_keeps_its_key_and_resolve_opens_it_as_an_ssh_key_alone(signed_ssh):
    verified = signed_ssh[2]
    secret = ssh_secret()
    key_id = accounts.add(ENGAGEMENT, "atomic", bytearray(secret), verified, kind="ssh_key")
    credential = accounts.resolve(ENGAGEMENT, "atomic", verified, kind="ssh_key")
    try:
        assert credential.key_id == key_id and bytes(credential.key) == secret
    finally:
        credential.zero()
    (added,) = [e for e in key_entries() if e["op"] == "added"]
    assert added["account_sha256"] == accounts.account_sha256("atomic", ATOMIC["target"], "ssh_key", "atomic")
    assert added["account_sha256"] != accounts.account_sha256("atomic", ATOMIC["target"], "ssh_key", "other")
    assert added["account_sha256"] != account_sha256("atomic", ATOMIC["target"])
    assert leaked(secret) == []


def test_a_reader_never_opens_a_credential_of_another_kind(signed_ssh):
    """Condition 1, both ways: a sign-in never gets the SSH key as a password, and the emulate lane never gets a password."""
    verified = signed_ssh[2]
    accounts.add(ENGAGEMENT, "atomic", bytearray(ssh_secret()), verified, kind="ssh_key")
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    with pytest.raises(accounts.AccountError, match="names its credential as ssh_key, and this call takes a password"):
        accounts.resolve(ENGAGEMENT, "atomic", verified)
    with pytest.raises(accounts.AccountError, match="names its credential as password, and this call takes a ssh_key"):
        accounts.resolve(ENGAGEMENT, "customer", verified, kind="ssh_key")


@pytest.mark.parametrize("account, kind, named", [("atomic", "password", "ssh_key"), ("customer", "ssh_key", "password")])
def test_add_refuses_a_kind_the_signed_entry_does_not_name_and_writes_nothing(signed_ssh, account, kind, named):
    verified = signed_ssh[2]
    secret = ssh_secret() if kind == "ssh_key" else canary()
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, account, bytearray(secret), verified, kind=kind)
    assert str(refused.value) == (f"engagement {ENGAGEMENT} account {account}: the signed scope names its credential as "
                                  f"{named}, and {kind} was given, so nothing was stored")
    assert key_entries() == [] and leaked(secret, str(refused.value)) == []


def _encrypted_header(pem: bytes) -> bytes:
    """`pem` with its OpenSSH header's cipher name changed from none, as an encrypted key's names one."""
    lines = pem.decode("ascii").splitlines()
    body = bytearray(base64.b64decode("".join(lines[1:-1])))
    at = body.index(b"\x00\x00\x00\x04none")
    body[at:at + 8] = b"\x00\x00\x00\x04nonx"
    return ("\n".join([lines[0], base64.b64encode(bytes(body)).decode("ascii"), lines[-1]]) + "\n").encode("ascii")


@pytest.mark.parametrize("secret", [
    pytest.param(lambda: ssh_secret(openssh(rsa.generate_private_key(public_exponent=65537, key_size=1024))),
                 id="an RSA key"),
    pytest.param(lambda: ssh_secret(_encrypted_header(openssh(ed25519.Ed25519PrivateKey.generate()))),
                 id="a header naming a cipher other than none"),
    pytest.param(lambda: ssh_secret(b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"),
                 id="no key in the frame"),
    pytest.param(lambda: b"atomic:" + b"not-base64url!" * 4, id="not base64url"),
    pytest.param(lambda: ssh_secret(user=b"Atomic"), id="a user name ssh would not take"),
    pytest.param(lambda: ssh_secret(user=b""), id="no user name"),
    pytest.param(lambda: ssh_secret(user=b"root"), id="root"),
    pytest.param(lambda: ssh_secret(user=b"atomic2"), id="a user name the signed scope does not name"),
    pytest.param(lambda: ssh_secret().replace(b":", b"", 1), id="no colon"),
])
def test_an_ssh_key_secret_out_of_its_form_is_refused_and_never_repeated(signed_ssh, secret):
    verified = signed_ssh[2]
    given = secret()
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "atomic", bytearray(given), verified, kind="ssh_key")
    assert str(refused.value).startswith(f"engagement {ENGAGEMENT} account atomic: the ssh_key is refused and nothing "
                                         "was stored: ")
    assert key_entries() == [] and leaked(given, str(refused.value)) == []


def test_the_store_rule_for_a_secret_does_not_move():
    """Condition 4: standard base64 holds a plus sign, which check_key refuses; base64url does not."""
    with pytest.raises(records.RecordError, match="plus sign"):
        records.check_key(b"atomic:" + b"ab+cd" * 8)
    records.check_key(ssh_secret())


def test_a_scope_that_changes_the_kind_after_add_leaves_the_key_unopened(signed_ssh, tmp_path):
    path, public, verified, private = signed_ssh
    accounts.add(ENGAGEMENT, "atomic", bytearray(ssh_secret()), verified, kind="ssh_key")
    doc = yaml.safe_load(path.read_text())
    # A password account names no ssh_user: the schema refuses one that does.
    doc["scope"]["accounts"][1].pop("ssh_user", None)
    doc["scope"]["accounts"][1]["credential_kind"] = "password"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, private)
    changed = scope.verify(path, public)
    with pytest.raises(accounts.AccountError, match="binds the credential to another account id, target or login name"):
        accounts.resolve(ENGAGEMENT, "atomic", changed)


# The login name a test runs as was signed nowhere, so the key file alone picked it, root included.
def test_a_key_is_kept_only_for_the_login_name_the_signed_scope_names(signed_ssh):
    verified = signed_ssh[2]
    for user, words in ((b"root", accounts.NOT_SSH_USER), (b"other", accounts.OTHER_SSH_USER)):
        with pytest.raises(accounts.AccountError) as refused:
            accounts.add(ENGAGEMENT, "atomic", bytearray(ssh_secret(user=user)), verified, kind="ssh_key")
        assert str(refused.value).endswith(words)
    assert key_entries() == []
    # Only the name root is refused, not one that begins with it.
    assert accounts.SSH_USER.fullmatch(b"rooted") and not accounts.SSH_USER.fullmatch(b"root")
    assert accounts.ssh_user(verified, "atomic") == "atomic" and accounts.ssh_user(verified, "customer") is None
    assert accounts.ssh_user(verified, "nobody") is None and accounts.ssh_user({}, None) is None


def test_a_scope_that_changes_the_login_name_after_add_leaves_the_key_unopened(signed_ssh):
    path, public, verified, private = signed_ssh
    accounts.add(ENGAGEMENT, "atomic", bytearray(ssh_secret()), verified, kind="ssh_key")
    doc = yaml.safe_load(path.read_text())
    doc["scope"]["accounts"][1]["ssh_user"] = "other"
    path.write_text(yaml.safe_dump(doc))
    scope.sign(path, private)
    with pytest.raises(accounts.AccountError, match="binds the credential to another account id, target or login name"):
        accounts.resolve(ENGAGEMENT, "atomic", scope.verify(path, public), kind="ssh_key")


def test_account_key_add_takes_the_kind_and_refuses_one_the_scope_does_not_name(signed_ssh, monkeypatch, capsys):
    secret = ssh_secret()
    read, write = os.pipe()
    os.write(write, secret)
    os.close(write)
    assert cli.main(add_argv(signed_ssh, "atomic", "--kind", "ssh_key", "--key-fd", str(read))) == 0
    assert capsys.readouterr().out.startswith("stored key ")
    read, write = os.pipe()
    os.write(write, secret)
    os.close(write)
    assert cli.main(add_argv(signed_ssh, "atomic", "--key-fd", str(read))) == 2
    err = capsys.readouterr().err
    assert "the signed scope names its credential as ssh_key, and password was given" in err
    assert leaked(secret, err) == []


def test_account_key_add_stores_the_labs_own_key_with_no_key_typed(signed_ssh, no_terminal, monkeypatch, capsys):
    # The scope names the host as the lab shows it; tests/test_lab.py holds what happens when it does not.
    monkeypatch.setattr(cli, "_emulate_key_fits", lambda _verified, _account: None, raising=False)
    # `--lab-emulate` takes the key knight lab up --emulate made. Failed before: no such option.
    secret = ssh_secret()
    handed: list[bytearray] = []

    def kept() -> bytearray:
        handed.append(bytearray(secret))
        return handed[-1]

    monkeypatch.setattr(cli.lab, "emulate_secret", kept)
    assert cli.main(add_argv(signed_ssh, "atomic", "--lab-emulate")) == 0
    out, err = capsys.readouterr()
    assert out.startswith("stored key ") and leaked(secret, out, err) == []
    # What the command read is zeroed once the store has it.
    assert handed[0] == bytes(len(secret))
    # A descriptor beside it is refused before any key is read, and so is an account that holds no ssh_key.
    assert cli.main(add_argv(signed_ssh, "atomic", "--lab-emulate", "--key-fd", "9")) == 2
    assert "takes no --key-fd" in capsys.readouterr().err and len(handed) == 1
    assert cli.main(add_argv(signed_ssh, "customer", "--lab-emulate")) == 2
    assert leaked(secret, capsys.readouterr().err) == []


# The key half is decoded byte by byte into one bytearray (accounts.b64url_into), at add and in
# the harness's watch, with the rules run.ps1's decoder keeps. Failed before the fix: no such decoder existed, and both
# sites went through base64.urlsafe_b64decode on an immutable copy of the padded text.

@pytest.mark.parametrize("size", list(range(1, 13)) + [251, 419])
def test_b64url_into_decodes_what_urlsafe_b64encode_wrote_into_a_bytearray(size):
    raw = bytes((n * 37 + 11) % 256 for n in range(size))
    text = base64.urlsafe_b64encode(raw).rstrip(b"=")
    with memoryview(text) as view:
        got = accounts.b64url_into(view)
    assert isinstance(got, bytearray) and got == raw


@pytest.mark.parametrize("text", [b"", b"A", b"AB=", b"A*BC", b"AB", b"QUJD+w", b"QUJD/w", b"QUJDRA=="])
def test_b64url_into_refuses_a_byte_off_the_alphabet_a_length_or_leftover_bits(text):
    with memoryview(text) as view:
        assert accounts.b64url_into(view) is None


def test_the_ssh_key_check_and_the_watch_read_the_key_through_the_one_decoder():
    import inspect

    from knight import run

    for source in (inspect.getsource(accounts._ssh_key_problem), inspect.getsource(run.open_password)):
        assert "b64url_into(" in source, source
        for copy in ("urlsafe_b64decode(", "bytes(watch)", "bytes(pem)", "bytes(secret[colon", "half + b"):
            assert copy not in source, copy


# --- An account whose credential is a Caldera server's API key --------
# The accounts row may name credential_kind caldera_key. Its sealed secret is the key alone, with no user name and no
# colon form, held to records.check_key's rule as it is: 16 to 4096 bytes of printable ASCII with none of
# TOOL_KEY_REFUSED. The kind is bound in the added entry's account_sha256, and each reader opens its own kind alone, so no
# sign-in or SSH session gets a Caldera key and a reader of a Caldera key gets no other kind. Each test here failed
# before: the schema and accounts.KINDS knew no caldera_key.
CALDERA = {"id": "red-key", "target": "juice-shop.lab.test", "role": "reader", "credential_ref": "lab-caldera",
           "credential_kind": "caldera_key"}


def caldera_key() -> bytes:
    """A Caldera API key as a server's configuration holds one, made at random: no colon, no user name."""
    return b"lab-canary-" + secrets.token_urlsafe(24).encode("ascii")


@pytest.fixture
def signed_caldera(tmp_path):
    """The example scope with a password account, an ssh_key account and a caldera_key account, signed."""
    path = tmp_path / "lab.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(CUSTOMER, ATOMIC, CALDERA)))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public), private


def test_a_caldera_key_account_keeps_its_key_alone_and_resolve_opens_it_as_a_caldera_key_alone(signed_caldera):
    verified = signed_caldera[2]
    secret = caldera_key()
    assert b":" not in secret
    key_id = accounts.add(ENGAGEMENT, "red-key", bytearray(secret), verified, kind="caldera_key")
    credential = accounts.resolve(ENGAGEMENT, "red-key", verified, kind="caldera_key")
    try:
        assert credential.key_id == key_id and bytes(credential.key) == secret
    finally:
        credential.zero()
    (added,) = [e for e in key_entries() if e["op"] == "added"]
    assert added["account_sha256"] == accounts.account_sha256("red-key", CALDERA["target"], "caldera_key")
    assert added["account_sha256"] != accounts.account_sha256("red-key", CALDERA["target"], "password")
    assert leaked(secret) == []


def test_no_other_reader_opens_a_caldera_key_and_a_caldera_reader_opens_no_other_kind(signed_caldera):
    """Condition 1, every way: a sign-in and an SSH session never get the Caldera key, and a Caldera reader never gets a
    password or an SSH key."""
    verified = signed_caldera[2]
    accounts.add(ENGAGEMENT, "red-key", bytearray(caldera_key()), verified, kind="caldera_key")
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    accounts.add(ENGAGEMENT, "atomic", bytearray(ssh_secret()), verified, kind="ssh_key")
    for kind in ("password", "ssh_key"):
        with pytest.raises(accounts.AccountError, match=f"names its credential as caldera_key, and this call takes a {kind}"):
            accounts.resolve(ENGAGEMENT, "red-key", verified, kind=kind)
    for account, named in (("customer", "password"), ("atomic", "ssh_key")):
        with pytest.raises(accounts.AccountError, match=f"names its credential as {named}, and this call takes a caldera_key"):
            accounts.resolve(ENGAGEMENT, account, verified, kind="caldera_key")


@pytest.mark.parametrize("account, kind, named", [("red-key", "password", "caldera_key"), ("red-key", "ssh_key", "caldera_key"),
                                                  ("customer", "caldera_key", "password"), ("atomic", "caldera_key", "ssh_key")])
def test_add_refuses_a_caldera_key_for_another_kind_and_another_kind_for_a_caldera_key(signed_caldera, account, kind, named):
    verified = signed_caldera[2]
    secret = caldera_key()
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, account, bytearray(secret), verified, kind=kind)
    assert str(refused.value) == (f"engagement {ENGAGEMENT} account {account}: the signed scope names its credential as "
                                  f"{named}, and {kind} was given, so nothing was stored")
    assert key_entries() == [] and leaked(secret, str(refused.value)) == []


@pytest.mark.parametrize("secret", [
    pytest.param(b"k" * 15, id="15 bytes"), pytest.param(b"k" * 4097, id="4097 bytes"), pytest.param(b"lab-canary key-with-a-space", id="a space"),
    pytest.param(b"lab-canary-key\n" + b"k" * 8, id="a line end"), pytest.param(b"lab-canary-key\x00" + b"k" * 8, id="a zero byte"),
    *[pytest.param(b"lab-canary-key" + byte + b"k" * 8, id=f"refused byte {byte!r}") for byte in REFUSED_BYTES],
])
def test_a_caldera_key_out_of_check_keys_rule_is_refused_and_never_repeated(signed_caldera, secret):
    verified = signed_caldera[2]
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "red-key", bytearray(secret), verified, kind="caldera_key")
    assert str(refused.value).startswith(f"engagement {ENGAGEMENT} account red-key: the caldera_key is refused and nothing was "
                                         "stored: ")
    assert key_entries() == []
    if len(secret) >= 16:
        assert leaked(secret, str(refused.value)) == []


def test_a_caldera_key_holding_a_colon_is_kept_whole(signed_caldera):
    """The key alone: a colon is one of its bytes, never a user name's end, so add seals it whole and resolve opens it
    whole."""
    verified = signed_caldera[2]
    secret = b"lab:canary:" + secrets.token_urlsafe(16).encode("ascii")
    accounts.add(ENGAGEMENT, "red-key", bytearray(secret), verified, kind="caldera_key")
    credential = accounts.resolve(ENGAGEMENT, "red-key", verified, kind="caldera_key")
    try:
        assert bytes(credential.key) == secret
    finally:
        credential.zero()
    assert accounts.CALDERA_KEY in accounts.KINDS and accounts.CALDERA_KEY == "caldera_key"


def test_account_key_add_on_a_terminal_asks_for_a_caldera_key_alone(signed_caldera, monkeypatch, capsys):
    """A caldera_key is asked for as the key alone, never in the SSH key's `<user name>:` form, which an operator who
    followed it would seal as a key no server takes; each kind has a form of its own."""
    secret, asked = caldera_key(), []

    def typed(prompt="Password: ", stream=None):
        asked.append(prompt)
        return secret.decode()

    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", typed)
    assert cli.main(add_argv(signed_caldera, "red-key", "--kind", "caldera_key")) == 0
    out, err = capsys.readouterr()
    assert asked == ["<the Caldera API key alone> for account red-key (not shown): "]
    assert leaked(secret, out, err) == []
    assert set(cli.ACCOUNT_KEY_FORMS) == set(accounts.KINDS) and len(set(cli.ACCOUNT_KEY_FORMS.values())) == len(accounts.KINDS)


def test_account_key_add_takes_the_caldera_key_kind_and_refuses_another(signed_caldera, capsys):
    secret = caldera_key()
    read, write = os.pipe()
    os.write(write, secret)
    os.close(write)
    assert cli.main(add_argv(signed_caldera, "red-key", "--kind", "caldera_key", "--key-fd", str(read))) == 0
    out = capsys.readouterr()
    assert out.out.startswith("stored key ") and leaked(secret, out.out, out.err) == []
    credential = accounts.resolve(ENGAGEMENT, "red-key", signed_caldera[2], kind="caldera_key")
    try:
        assert bytes(credential.key) == secret
    finally:
        credential.zero()
    read, write = os.pipe()
    os.write(write, secret)
    os.close(write)
    assert cli.main(add_argv(signed_caldera, "red-key", "--key-fd", str(read))) == 2
    err = capsys.readouterr().err
    assert "the signed scope names its credential as caldera_key, and password was given" in err
    assert leaked(secret, err) == []


# --- An account whose credential reads one cloud provider ---------------------------------------
# The accounts row names credential_kind cloud_token and its provider, never a target. The store keeps the provider's own token,
# a real one too, under the rule of an API key (records.check_key); every token here is made up. The tests of the kind
# failed before the schema and accounts.KINDS knew a cloud_token, and those of a real token's form while add kept a stand-in alone.
GH_READER = {"id": "gh-reader", "provider": "github", "role": "reader", "credential_ref": "gh-reader-key", "credential_kind": "cloud_token"}
CLOUD_SUBJECT = {"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}
CLOUD_READ = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "cloud-audit", "tool": "github-org", "profile": "settings",
              "subject_kind": "cloud_subject", "subject": "example-org", "target": "api.github.com", "cloud_account": "gh-reader"}
# The prefix GitHub gives each kind of its tokens. Each stands apart from its random half, so no text here has a token's shape.
PREFIXES = ["gh" + kind + "_" for kind in "pousr"] + ["github" + "_pat_"]


def provider_token(prefix: str = PREFIXES[0]) -> bytes:
    """A made up token in a form of GitHub's, which opens nothing: the prefix it gives a kind of token, and a random half."""
    return prefix.encode() + secrets.token_hex(18).encode("ascii")


def long_token() -> bytes:
    """A made up App installation token in GitHub's longer form of 2026: about 520 characters with two dots."""
    return PREFIXES[3].encode() + b"1234567_" + b".".join(secrets.token_urlsafe(n).encode("ascii") for n in (27, 270, 64))


def stand_in() -> bytes:
    """A stand-in for a provider's token, made at random."""
    return b"knight-stand-in-" + secrets.token_hex(16).encode("ascii")


@pytest.fixture
def signed_cloud(tmp_path):
    """The example scope with a password account and a cloud_token account, signed."""
    path = tmp_path / "lab.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(CUSTOMER, GH_READER)))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public, scope.verify(path, public), private


def with_subjects(verified, *rows):
    """The verified scope with `rows` as its cloud_subjects. Signing a row needs the administrator's file, which
    tests/test_scope.py stands in for; the reader below reads the rows of the scope it is handed."""
    return {**verified, "cloud_subjects": list(rows)}


@pytest.mark.parametrize("make", [
    *(pytest.param(lambda prefix=prefix: provider_token(prefix), id=prefix) for prefix in PREFIXES),
    pytest.param(long_token, id="GitHub's longer form"),
    pytest.param(lambda: secrets.token_hex(20).encode("ascii"), id="GitHub's old form"),
    pytest.param(stand_in, id="a stand-in"),
])
def test_a_cloud_token_account_keeps_a_real_providers_token_and_resolve_opens_it_as_a_cloud_token_alone(signed_cloud, make):
    """Failed before for each form but the last: the key store kept a stand-in alone, and refused a real token by its name."""
    verified, secret = signed_cloud[2], make()
    key_id = accounts.add(ENGAGEMENT, "gh-reader", bytearray(secret), verified, kind="cloud_token")
    credential = accounts._resolve(ENGAGEMENT, "gh-reader", verified, kind="cloud_token")
    try:
        assert credential.key_id == key_id and bytes(credential.key) == secret
    finally:
        credential.zero()
    # Bound to the account's id, its provider and its kind: another provider or another kind gives another hash.
    (added,) = [e for e in key_entries() if e["op"] == "added"]
    assert added["account_sha256"] == accounts.account_sha256("gh-reader", "github", "cloud_token")
    assert (added["kind"], added["provider"]) == ("cloud_token", "github")
    for kind in ("password", "ssh_key", "caldera_key"):
        with pytest.raises(accounts.AccountError, match=f"names its credential as cloud_token, and this call takes a {kind}"):
            accounts.resolve(ENGAGEMENT, "gh-reader", verified, kind=kind)
    assert leaked(secret) == []


# The one form a cloud_token has is the API key's own (records.check_key): long enough that the search of an output does not
# match by chance, and no byte that could break the header it is sent in.
@pytest.mark.parametrize("make, why", [
    pytest.param(lambda: b"k" * 15, "shorter than 16 bytes", id="15 characters"),
    pytest.param(lambda: b"k" * 4097, "longer than 4096 bytes", id="4097 characters"),
    pytest.param(lambda: provider_token() + b"\n", "outside printable ASCII", id="a line end"),
    pytest.param(lambda: b"Bearer " + provider_token(), "outside printable ASCII", id="a space"),
    pytest.param(lambda: b'"' + provider_token() + b'"', "holds a quote", id="quoted"),
])
def test_a_cloud_token_out_of_an_api_keys_form_is_refused_in_fixed_words_and_never_kept(signed_cloud, make, why):
    secret = make()
    with pytest.raises(accounts.AccountError) as refused:
        accounts.add(ENGAGEMENT, "gh-reader", bytearray(secret), signed_cloud[2], kind="cloud_token")
    said = str(refused.value)
    assert said.startswith(f"engagement {ENGAGEMENT} account gh-reader: the cloud_token is refused and nothing was stored: ") and why in said
    assert key_entries() == [] and leaked(secret, said) == []


def test_a_password_accounts_store_takes_no_cloud_token_and_a_cloud_account_no_password(signed_cloud):
    # The scope's entry names the kind, so a token given for a password account, or the other way round, is never sealed.
    for account, secret, given, named in (("customer", provider_token(), "cloud_token", "password"), ("gh-reader", canary(), "password", "cloud_token")):
        with pytest.raises(accounts.AccountError, match=f"names its credential as {named}, and {given} was given, so nothing was stored"):
            accounts.add(ENGAGEMENT, account, bytearray(secret), signed_cloud[2], kind=given)
        assert leaked(secret) == []
    assert key_entries() == []


def test_a_cloud_credential_is_opened_by_its_own_reader_alone(signed_cloud):
    """A cloud_token opens for the two profiles of github-org, Knight's
    own reader, in cloud-audit and for no other lane, tool or profile, Prowler among them, and for the account of the one
    row of the call's subject. Failed before: the one reader was prowler's github profile; and for repositories
    before that profile had its file."""
    verified, secret = with_subjects(signed_cloud[2], CLOUD_SUBJECT), stand_in()
    key_id = accounts.add(ENGAGEMENT, "gh-reader", bytearray(secret), verified, kind="cloud_token")
    for named in ({"subject": "example-org"}, {"subject": "Example-Org"}, {"profile": "repositories"}):
        credential = accounts.open_cloud(dict(CLOUD_READ, **named), verified)
        try:
            assert credential.key_id == key_id and bytes(credential.key) == secret
        finally:
            credential.zero()
    for other in ({"lane": "cicd"}, {"tool": "kubescape"}, {"tool": "prowler", "profile": "github"}, {"profile": "aws"}, {"profile": None}):
        with pytest.raises(accounts.AccountError, match="no cloud credential is opened for this call's lane, tool and profile"):
            accounts.open_cloud(dict(CLOUD_READ, **other), verified)
    # The standard input route writes one for those same two profiles, and for no other.
    assert [(row.lane, row.tool, row.profile) for row in accounts.PROFILES if accounts.kind_for(row) == "cloud_token"] == [
        ("cloud-audit", "github-org", "settings"), ("cloud-audit", "github-org", "repositories")]


@pytest.mark.parametrize("call, rows", [
    pytest.param({"subject": "another-org"}, [CLOUD_SUBJECT], id="a subject the scope does not list"),
    pytest.param({"subject": 7}, [CLOUD_SUBJECT], id="a subject that is no text"),
    pytest.param({}, [], id="no rows"),
    pytest.param({}, [CLOUD_SUBJECT, dict(CLOUD_SUBJECT, id="Example-Org")], id="a subject listed twice"),
    pytest.param({"cloud_account": "customer"}, [CLOUD_SUBJECT], id="another account than the row's"),
    pytest.param({"cloud_account": None}, [CLOUD_SUBJECT], id="no account"),
    pytest.param({}, [dict(CLOUD_SUBJECT, provider="aws")], id="another provider"),
])
def test_a_cloud_credential_is_opened_for_the_one_row_of_the_calls_subject(signed_cloud, call, rows):
    verified = with_subjects(signed_cloud[2], *rows)
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(stand_in()), verified, kind="cloud_token")
    with pytest.raises(accounts.AccountError, match="the signed scope's cloud_subjects give this call's subject no one row of its provider and account"):
        accounts.open_cloud(dict(CLOUD_READ, **call), verified)


def test_a_cloud_reader_opens_no_password_for_a_row_that_names_one(signed_cloud):
    # sign refuses such a row; the reader asks for the kind again of whatever scope it is handed.
    verified = with_subjects(signed_cloud[2], dict(CLOUD_SUBJECT, account="customer"))
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    with pytest.raises(accounts.AccountError, match="names its credential as password, and this call takes a cloud_token"):
        accounts.open_cloud(dict(CLOUD_READ, cloud_account="customer"), verified)


def test_account_key_add_on_a_terminal_asks_for_a_cloud_providers_token(signed_cloud, monkeypatch, capsys):
    secret, asked = provider_token(), []

    def typed(prompt="Password: ", stream=None):
        asked.append(prompt)
        return secret.decode()

    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", typed)
    assert cli.main(add_argv(signed_cloud, "gh-reader", "--kind", "cloud_token")) == 0
    out, err = capsys.readouterr()
    assert asked == ["<the cloud provider's token alone, best one that can only read> for account gh-reader (not shown): "]
    assert leaked(secret, out, err) == []


def test_a_cloud_token_is_opened_by_open_cloud_alone_and_never_by_resolve(signed_cloud):
    """Failed before: resolve opened one for any caller that passed the kind, with no look at the signed row of the call's subject."""
    verified, secret = with_subjects(signed_cloud[2], CLOUD_SUBJECT), provider_token()
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(secret), verified, kind="cloud_token")
    with pytest.raises(accounts.AccountError, match="a cloud_token is opened for a cloud-audit call's subject alone"):
        accounts.resolve(ENGAGEMENT, "gh-reader", verified, kind="cloud_token")
    opened = accounts.open_cloud(CLOUD_READ, verified)
    assert bytes(opened.key) == secret and resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    opened.zero()


def test_a_cloud_token_that_cannot_be_opened_is_refused_in_words_that_hold_none_of_it(signed_cloud, monkeypatch):
    verified, secret = with_subjects(signed_cloud[2], CLOUD_SUBJECT), long_token()
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(secret), verified, kind="cloud_token")

    def fails(*_a, **_k):
        raise audit.LockTimeout("the audit chain's lock stayed held")

    with monkeypatch.context() as held:
        held.setattr(accounts.audit, "entries", fails)
        with pytest.raises(audit.LockTimeout) as waited:
            accounts.open_cloud(CLOUD_READ, verified)
    file = key_file("acct-gh-reader-key")
    file.write_bytes(file.read_bytes()[:-1] + b"0")
    with pytest.raises(accounts.AccountError) as torn:
        accounts.open_cloud(CLOUD_READ, verified)
    assert leaked(secret, str(waited.value), str(torn.value)) == []


def test_key_add_refuses_a_kind_the_scope_does_not_name_before_it_asks_for_the_secret(signed_cloud, monkeypatch, capsys):
    """Failed before: a real token was typed at a password's prompt, and refused after that."""
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: pytest.fail("the secret was asked for"))
    assert cli.main(add_argv(signed_cloud, "gh-reader")) == 2
    assert "the signed scope names its credential as cloud_token, and password was given, so nothing was stored" in capsys.readouterr().err


def test_removing_a_cloud_key_says_that_the_key_lives_on_at_its_provider(signed_cloud, capsys):
    """Failed before: the command said "removed key" and no more, and the person heard of the provider at close, weeks later."""
    path, public, verified = signed_cloud[0], signed_cloud[1], signed_cloud[2]
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(provider_token()), verified, kind="cloud_token")
    said = {}
    for account in ("customer", "gh-reader"):
        capsys.readouterr()
        assert cli.main(["account", "key", "remove", "--scope", str(path), "--pub", str(public), "--account", account]) == 0
        said[account] = capsys.readouterr().out.splitlines()[1:]
    assert said == {"customer": [], "gh-reader": ["by hand: the key itself lives on at github: rotate or delete it there"]}


def test_a_cloud_token_is_typed_only_once_no_core_file_can_hold_it(signed_cloud, monkeypatch):
    """Failed before: the core size limit was 0 where a call opens the token, and not where a person gives it."""
    order, secret = [], provider_token()
    monkeypatch.setattr(accounts.keystore, "no_core", lambda: order.append("no core"))
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: order.append("typed") or secret.decode())
    assert cli.main(add_argv(signed_cloud, "gh-reader", "--kind", "cloud_token")) == 0
    assert order == ["no core", "typed"]


def test_a_host_that_keeps_its_core_limit_refuses_a_cloud_token_in_words_before_it_is_typed_or_opened(signed_cloud, monkeypatch, capsys):
    """Failed before: knight account key add ended in a traceback, since the keystore's error is none a command refuses with."""
    verified = with_subjects(signed_cloud[2], CLOUD_SUBJECT)
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(provider_token()), verified, kind="cloud_token")

    def kept(*_a):
        raise ValueError("not allowed to lower the limit")

    monkeypatch.setattr(accounts.keystore.resource, "setrlimit", kept)
    with pytest.raises(accounts.AccountError, match="no cloud token is taken or opened: core dumps could not be switched off"):
        accounts.open_cloud(CLOUD_READ, verified)
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: pytest.fail("the token was asked for"))
    assert cli.main(add_argv(signed_cloud, "gh-reader", "--kind", "cloud_token")) == 2
    assert "refuse: no cloud token is taken or opened: core dumps could not be switched off" in capsys.readouterr().err


@pytest.mark.parametrize("held", [{}, {"provider": None}, {"provider": ""}, {"provider": ["github"]}])
def test_a_cloud_keys_entry_that_names_no_provider_is_said_to_name_none(monkeypatch, capsys, held):
    """Failed before: the line sent a person to end the key at None."""
    entry = {"kind": accounts.TOOL_KEY_ENTRY, "data": {"op": "added", "kind": "cloud_token", "source": f"{accounts.PREFIX}gh-reader-key", "key_id": "0" * 16, **held}}
    monkeypatch.setattr(accounts.audit, "entries", lambda engagement: [entry])
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    assert accounts.cloud_keys_given(ENGAGEMENT) == [("gh-reader-key", accounts.UNNAMED_PROVIDER, 1)]
    cli._cloud_keys_to_end(ENGAGEMENT, True)
    said = capsys.readouterr().out
    assert "at a provider the audit chain does not name; close deleted the copy in Knight's own store, and a backup may still hold one" in said and "None" not in said


def test_a_cloud_key_knight_was_ever_given_is_named_from_the_chain_and_asked_about_last(signed_cloud, monkeypatch, capsys):
    """Failed before: close said nothing of a cloud key, whose life goes on at the provider after Knight's copy is gone."""
    def said(purged: bool = True) -> list[str]:
        capsys.readouterr()
        cli._cloud_keys_to_end(ENGAGEMENT, purged)
        return capsys.readouterr().out.splitlines()

    verified = signed_cloud[2]
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=False))
    accounts.add(ENGAGEMENT, "customer", bytearray(canary()), verified)
    assert accounts.cloud_keys_given(ENGAGEMENT) == [] and said() == []
    first, second = provider_token(), provider_token()
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(first), verified, kind="cloud_token")
    assert accounts.cloud_keys_given(ENGAGEMENT) == [("gh-reader-key", "github", 1)]
    # With no terminal nothing is asked, and the step is printed.
    monkeypatch.setattr("builtins.input", lambda prompt: pytest.fail("asked with no terminal"))
    lives = "and a key lives on at its provider until it is ended there"
    assert said() == [f"by hand: rotate or delete the key kept under the handle gh-reader-key at github; close deleted the copy in Knight's own store, and a backup may still hold one, {lives}"]
    # A key replaced and one removed each live on at the provider, so both are counted.
    accounts.add(ENGAGEMENT, "gh-reader", bytearray(second), verified, kind="cloud_token")
    accounts.remove(ENGAGEMENT, "gh-reader", verified)
    assert accounts.cloud_keys_given(ENGAGEMENT) == [("gh-reader-key", "github", 2)]
    step = "rotate or delete all 2 keys kept under the handle gh-reader-key at github"
    printed = f"by hand: {step}; close deleted the copy in Knight's own store, and a backup may still hold one, {lives}"
    # A purge that failed never reads as a copy deleted.
    assert said(purged=False) == [f"by hand: {step}; Knight's copy may still be on this machine, see NOT purged above, {lives}"]
    # On a terminal the step stands before the question, whatever is answered, at the end of the input and at Ctrl-C too.
    monkeypatch.setattr(sys, "stdin", _Stdin(tty=True))
    asked = []

    def answers(given):
        def answer(prompt):
            asked.append(prompt)
            if isinstance(given, str):
                return given
            raise given
        return answer

    for given, left in (("yes", []), ("", [f"still to do: {step}"]), ("no", [f"still to do: {step}"]), (EOFError(), [f"still to do: {step}"]), (KeyboardInterrupt(), [])):
        monkeypatch.setattr("builtins.input", answers(given))
        assert said() == [printed, *left], given
    assert asked == [f"Is this done: {step}? [y/N] "] * 5
    assert leaked(first, printed, *asked) == leaked(second, printed, *asked) == []

    # The engagement is closed by then, so a chain that cannot be read again, for any reason, ends in words and not in a refusal.
    for fault in (audit.AuditError("the chain does not verify"), OSError("the disk went away"), UnicodeDecodeError("utf-8", b"\xff", 0, 1, "no text")):
        def torn(_engagement, fault=fault):
            raise fault

        monkeypatch.setattr(accounts.audit, "entries", torn)
        assert said() == ["by hand: the audit chain could not be read again, so Knight cannot name the cloud keys it was given: rotate or delete each one at its provider"]


# Real passwords hold the characters an API key may not, and many are short. Failed before: the store
# held a test account's secret to the API key's rule, 16 bytes and none of these.
@pytest.mark.parametrize("char", KEPT_BYTES)
def test_a_password_with_the_characters_real_ones_hold_is_kept_and_opens_whole(signed, char):
    _, _, verified, _ = signed
    secret = b"a" + char + b"b:pw" + char + b"45678"
    key_id = accounts.add(ENGAGEMENT, "customer", bytearray(secret), verified)
    assert len(secret) < records.TOOL_KEY_MIN
    opened = accounts.resolve(ENGAGEMENT, "customer", verified)
    assert (opened.key_id, bytes(opened.key)) == (key_id, secret)


def test_an_api_key_keeps_its_own_rule_in_the_same_store(signed):
    # The control: the wider rule is the account source's alone, by its prefix.
    for bad in (b"short", b"k" * 16 + b"&", b"k" * 16 + b" "):
        with pytest.raises(records.RecordError):
            records.write_tool_key(ENGAGEMENT, "shodan", bad)
    for bad in (b"", b"u:" + b"p" * 4096, b"u:p\x1f2345678"):
        with pytest.raises(records.RecordError):
            records.check_password(bad)
