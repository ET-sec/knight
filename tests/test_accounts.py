"""The test accounts a scope lists: the sealed source name of an account's handle, and whether a call's account is
listed for its target (src/knight/accounts.py). Failed before: the module did not exist."""

import pytest

from knight import accounts, accountsource, naming, records

ACCOUNT = {"id": "customer", "target": "juice-shop.lab.test", "role": "customer", "credential_ref": "juice-customer"}
SCOPE = {"accounts": [
    "not a mapping",
    ACCOUNT,
    {"id": "range-user", "target": "192.0.2.0/24", "role": "customer", "credential_ref": "range-user"},
    {"id": "elsewhere", "target": "other.lab.test", "role": "customer", "credential_ref": "elsewhere"},
]}


@pytest.mark.parametrize("handle", ["juice-admin", "a" * 59, "x_9"])
def test_source_for_names_the_sealed_source_of_a_handle(handle):
    source = accounts.source_for(handle)
    assert source == "acct-" + handle
    assert records.SOURCE.fullmatch(source)


@pytest.mark.parametrize("handle", ["a" * 60, 7, None, ["juice-admin"], "../x", "Juice-admin", "juice.admin", ""])
def test_source_for_refuses_a_handle_that_names_no_sealed_source_and_never_repeats_it(handle):
    with pytest.raises(accounts.AccountError) as refused:
        accounts.source_for(handle)
    reason = str(refused.value)
    assert repr(handle) not in reason
    if isinstance(handle, str) and handle:
        assert handle not in reason


def test_an_account_is_listed_for_its_own_target():
    assert accounts.listed(SCOPE, "customer", "juice-shop.lab.test")


def test_an_account_whose_entry_is_a_range_is_listed_for_an_address_the_range_holds():
    assert accounts.listed(SCOPE, "range-user", "192.0.2.10")
    assert not accounts.listed(SCOPE, "range-user", "198.51.100.10")


def test_an_account_is_not_listed_for_another_target():
    assert not accounts.listed(SCOPE, "customer", "other.lab.test")
    assert not accounts.listed(SCOPE, "elsewhere", "juice-shop.lab.test")
    assert not accounts.listed(SCOPE, "customer", "192.0.2.10")


def test_an_unlisted_account_is_not_listed():
    assert not accounts.listed(SCOPE, "admin", "juice-shop.lab.test")
    assert not accounts.listed(SCOPE, "not a mapping", "juice-shop.lab.test")


@pytest.mark.parametrize("account", [None, "", 7, ["customer"], {"id": "customer"}])
def test_an_account_that_is_not_text_or_is_empty_is_not_listed(account):
    assert not accounts.listed(SCOPE, account, "juice-shop.lab.test")


@pytest.mark.parametrize("target", [None, 7, ["juice-shop.lab.test"]])
def test_a_target_that_is_not_text_is_not_listed(target):
    assert not accounts.listed(SCOPE, "customer", target)


@pytest.mark.parametrize("scope", [{}, {"accounts": None}, {"accounts": "customer"}, {"accounts": {"customer": ACCOUNT}}, {"accounts": []}])
def test_a_scope_with_no_accounts_list_lists_no_account(scope):
    assert not accounts.listed(scope, "customer", "juice-shop.lab.test")


@pytest.mark.parametrize("spelled", ["JUICE-SHOP.LAB.TEST", "Juice-Shop.lab.test.", "juice-shop.lab.test."])
def test_a_host_name_written_in_another_case_or_with_one_trailing_dot_is_listed(spelled):
    # Scope matching reads a name in lower case with one trailing dot removed, as naming.canonical_target spells it.
    assert naming.canonical_target(spelled) == "juice-shop.lab.test"
    assert accounts.listed(SCOPE, "customer", spelled)
    respelled = {"accounts": [dict(ACCOUNT, target=spelled)]}
    assert accounts.listed(respelled, "customer", "juice-shop.lab.test")


def test_a_host_name_with_two_trailing_dots_or_not_ascii_is_not_listed():
    assert naming.canonical_target("juice-shop.lab.test..") != "juice-shop.lab.test"
    assert not accounts.listed(SCOPE, "customer", "juice-shop.lab.test..")
    assert not accounts.listed(SCOPE, "customer", "juice-shop.lab.tеst")


@pytest.mark.parametrize("lane, tool, name, kind", accountsource.ROUTES)
def test_only_a_password_is_counted_as_a_sign_in_and_asked_to_be_shown_first(lane, tool, name, kind, monkeypatch):
    """An SSH key, a Caldera key and a cloud token pass the account route too, and no account call can show that one works. Failed
    before: every Atomic test over SSH and every Caldera import was refused until an account call had shown a password it does not
    have, and two of them that ended done locked the account."""
    call = {"engagement": "e", "lane": lane, "tool": tool, "profile": name, "account": "a"}
    entries = [{"seq": 1, "kind": "tool_key", "data": {}}]
    monkeypatch.setattr(accounts.toolkey, "live_keys", lambda found: {"source": "k" * 8})
    monkeypatch.setattr(accounts, "sealed_source", lambda *a: "source")
    password = kind == accounts.PASSWORD
    assert (accounts.unshown(call, {}, entries) is None) is (not password or name == accounts.PROVING)
    assert accounts.key_ids({"credential_key_id": "k" * 8}, call) == (["k" * 8] * accounts.tries(call) if password else None)
