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

    def store_refuses(engagement, account_id, given, verified_scope):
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


# Finding 1: the tool splits the secret at its first colon, so accounts.add takes `<user name>:<password>` alone: a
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


MOVED = "the audit chain's added entry for its key binds the password to another account id or target than the verified "


# Finding 6, scenario A: the handle's entry moved to another target, or given to another account id, by a later signed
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
                      "the password again with knight account key add")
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


# Finding 6, scenario B: a later scope drops the account. Its password is removed by the sealed source the chain names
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
# Each failed with its guard taken out of a scratch copy of accounts.py, as the round's notes record.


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
