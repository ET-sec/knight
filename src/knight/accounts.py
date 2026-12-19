"""The test accounts a signed scope lists, read the way the gate reads them, and each account's password sealed in the
engagement's key store.

A scope's `accounts` block names test accounts of the practice lab: each has an id, the target it belongs to, a role, a
handle (`credential_ref`) and an optional typed sign-in step. The scope holds no password. The password is sealed in
the engagement's tool key store, the one `knight osint key` and `knight mcp key` keep keys in (records.write_tool_key
and the three functions beside it), under the source name `source_for` gives the handle. `listed` says whether a
call's account is listed for the call's target, by the planner's copy of the gate's `matches` (rules/common.py
`_matches_one`).

`add` and `remove` keep and drop one account's password and append one `tool_key` entry each, in the two shapes
osint.add_key and osint.remove_key write, so the chain names the source and the key id and never the account's role,
target or password. The added entry also holds `account_sha256` (account_sha256), the hash of the account id and its
target that the password is bound to. `resolve` opens it for one call, and `gone_at_commit` checks the opened key id
again inside the call's commit. Every refusal is one AccountError in fixed words that name the
engagement and, once the scope lists it, the account id; an account id the scope does not list is not repeated, since
it is whatever was typed. No function here logs, prints, formats or repeats a password, and every bytearray holding
one is zeroed in a `finally` unless it is handed on in a broker.Credential, which the caller zeroes. The environment
is never read.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
from typing import Any

from knight import audit, broker, keystore, naming, records, toolkey
from knight.accountsource import PREFIX as PREFIX
from knight.rules import common

# PREFIX, the start of the sealed source name every account's credential is kept under, lives in the leaf module
# accountsource, which scope.py reads without loading this one.
# The chain entry kind osint.TOOL_KEY_ENTRY names, as toolkey keeps it; tests/test_accounts_keys.py holds the two equal.
TOOL_KEY_ENTRY = toolkey.TOOL_KEY_ENTRY
# The account route's table: the profiles that take a test account's sealed password on their standard input. It
# stands beside toolkey.PROFILES, the token table; scripts/check_repo.py STDIN_KEY_PROFILES is the two together, held
# equal by tests/test_profile.py.
# The swap profile takes two, the owner's and the actor's, as a pair of frames (container.key_feed). The
# upgrade profile takes one, as the account profile does.
SWAP_ROW = toolkey.Row("web", "signin", "swap")
# The seed profile takes the same two frames, and writes one canary into the
# owner's object before it reads.
SEED_ROW = toolkey.Row("web", "signin", "seed")
UPGRADE_ROW = toolkey.Row("web", "signin", "upgrade")
PROFILES: tuple[toolkey.Row, ...] = (toolkey.Row("web", "signin", "account"), SWAP_ROW, SEED_ROW, UPGRADE_ROW)
# The rows whose call names an owner beside its account and signs both in by one step (run.account_slots).
TWO_ACCOUNTS: tuple[toolkey.Row, ...] = (SWAP_ROW, SEED_ROW)


# The fewest bytes the password half of `<user name>:<password>` may hold. The tool splits
# the secret at its first colon, and run.account_watch searches the tool's output for that half, so a short one could
# match by chance.
PASSWORD_MIN = 8
# Why add refuses a secret out of that form, in fixed words that quote none of it.
NO_COLON = "the secret holds no colon, and it must be <user name>:<password>"
NO_USER = "the secret's user name, before its first colon, is empty"
SHORT_PASSWORD = f"the secret's password, after its first colon, is shorter than {PASSWORD_MIN} bytes"


class AccountError(Exception):
    """A refusal of this module, in fixed words: a handle that names no sealed source, which is never repeated, or an
    account whose password cannot be kept, removed or opened. No reason holds a byte of a password."""


def source_for(handle: object) -> str:
    """The sealed source name of an account's handle: PREFIX and the handle, a name records.SOURCE takes."""
    if not isinstance(handle, str) or not handle:
        raise AccountError("an account's credential_ref is not text of at least one character, so it names no sealed source")
    source = PREFIX + handle
    if not records.SOURCE.fullmatch(source):
        raise AccountError("an account's credential_ref names no sealed source: it must be at most 59 characters, each a "
                           "lower case letter, a digit, an underscore or a hyphen")
    return source


def listed(scope: dict[str, Any], account: object, target: object) -> bool:
    """Whether the scope lists `account` by id for `target`, as the gate's `matches` reads a target.

    The entry's target matches when both read as one host once spelled as naming.canonical_target spells them, or when
    the entry is an address or a range that holds the target's address. An account that is not text or is empty, a
    target that is not text, a target that spelling refuses, and a scope with no list under `accounts` list nothing.
    """
    if not isinstance(account, str) or not account or not isinstance(target, str):
        return False
    entries = scope.get("accounts") if isinstance(scope, dict) else None
    if not isinstance(entries, list):
        return False
    try:
        wanted = naming.canonical_target(target)
    except naming.GraphError:
        return False
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("id") != account or not isinstance(entry.get("target"), str):
            continue
        try:
            if common._matches_one(wanted, entry["target"]):
                return True
        except naming.GraphError:
            continue
    return False


def _entry(verified_scope: dict[str, Any], account_id: object) -> dict[str, Any] | None:
    """The entry of the verified scope's `accounts` that has the id `account_id`, or None."""
    entries = verified_scope.get("accounts")
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and isinstance(account_id, str) and account_id and entry.get("id") == account_id:
            return entry
    return None


def account_sha256(account_id: str, target: str) -> str:
    """The SHA-256 an added entry binds an account's password to: the account id and its
    target as naming.canonical_target spells it, as one compact JSON array, so a later scope that gives the handle to
    another id or another target gives another hash."""
    return hashlib.sha256(json.dumps([account_id, naming.canonical_target(target)], separators=(",", ":")).encode()).hexdigest()


def _bound(engagement: str, account_id: str, entry: dict[str, Any]) -> str:
    """account_sha256 of a listed entry, refused in fixed words for a target that spelling refuses."""
    target = entry.get("target")
    try:
        if isinstance(target, str):
            return account_sha256(account_id, target)
    except naming.GraphError:
        pass
    raise AccountError(f"engagement {engagement} account {account_id}: its target cannot be spelled as scope matching "
                       "spells it, so no password is bound to it")


def sealed_source(engagement: str, account_id: object, verified_scope: dict[str, Any]) -> str:
    """The sealed source name of the account the verified scope lists by `account_id`, for `engagement`.

    Refused for an engagement the verified scope does not name (keystore.scope_refusal), and for an account id its
    `accounts` block does not list, in words that do not repeat that id. Nothing is read or written, so
    `knight account key add` asks this before the password is asked for.
    """
    why = keystore.scope_refusal(engagement, verified_scope)
    if why:
        raise AccountError(why)
    entry = _entry(verified_scope, account_id)
    if entry is not None:
        return source_for(entry.get("credential_ref"))
    raise AccountError(f"the verified scope of engagement {engagement} lists no account by the id given, so no password "
                       "is kept, removed or opened for it; name an id from the scope's accounts block")


def _closed(engagement: str, account_id: str) -> AccountError:
    return AccountError(f"engagement {engagement} is closed, and close removed its keys with the rest of its store, so "
                        f"no password of account {account_id} is kept or removed there")


def _live_secret_again(engagement: str, source: str, secret: bytes | bytearray) -> str | None:
    """The key id of the account's stored password when `secret` is that password, else None, as osint._live_key_again.

    The stored copy is opened, compared with `secret` in constant time (hmac.compare_digest) and zeroed on every path.
    A stored copy that does not open is None here, so add replaces it.
    """
    try:
        key_id, current = records.open_tool_key(engagement, source)
    except records.RecordError:
        return None
    try:
        return key_id if hmac.compare_digest(current, secret) else None
    finally:
        current[:] = bytes(len(current))


def add(engagement: str, account_id: str, secret: bytes | bytearray, verified_scope: dict[str, Any]) -> str:
    """Keep `secret` sealed as the password of the account the verified scope lists by `account_id`, replacing an
    earlier one; returns the new key id.

    Refused, with nothing written, in this order: an engagement the verified scope does not name; an account id the
    scope's `accounts` does not list; a closed engagement; a password records.check_key refuses, in its fixed words;
    a secret with no colon, an empty user name before its first colon or fewer than PASSWORD_MIN bytes after it; an
    engagement that cannot have a writer card (keystore.ensure); and the account's live password given again
    (_live_secret_again) while its added entry binds it to the account_sha256 bound now, since a second added entry
    would read as a new password. The same password under another binding, which a later scope that moved the handle
    gives, is written, so the new binding is recorded and resolve opens it. records.write_tool_key then writes
    the sealed file under `acct-<credential_ref>`, and the chain gains one `tool_key` entry naming that source, the new
    key id, the id it replaced and the account_sha256 the password is bound to, and nothing of the account's role,
    target or password in the clear. A chain that refuses the
    entry leaves no key file behind, as osint.add_key does. The caller zeroes `secret`.
    """
    source = sealed_source(engagement, account_id, verified_scope)
    if audit.marker_there(engagement):
        raise _closed(engagement, account_id)
    try:
        records.check_key(secret)
        colon = secret.find(b":")
        form = NO_COLON if colon < 0 else NO_USER if colon == 0 else SHORT_PASSWORD if len(secret) - colon - 1 < PASSWORD_MIN else None
        if form is not None:
            raise records.RecordError(form)
    except records.RecordError as exc:
        raise AccountError(f"engagement {engagement} account {account_id}: the password is refused and nothing was "
                           f"stored: {exc}") from None
    bound = _bound(engagement, account_id, _entry(verified_scope, account_id) or {})
    try:
        keystore.ensure(engagement, scope=verified_scope)
        entries = audit.entries(engagement)
        replaced = toolkey.live_keys(entries).get(source)
        # The same password under another binding is written: after a later scope moves
        # the handle, resolve refuses the old binding and names this command as the cure, so the refusal below holds
        # only while the live key's added entry is bound to the account id and target bound now.
        if replaced is not None and _added(entries, source, replaced).get("account_sha256") == bound:
            again = _live_secret_again(engagement, source, secret)
            if again is not None:
                raise AccountError(f"engagement {engagement} account {account_id} already keeps this password, as key "
                                   f"{again}: adding it again changes nothing, so nothing is written")
        key_id = records.write_tool_key(engagement, source, secret)
    except (keystore.KeystoreError, records.RecordError, audit.AuditError) as exc:
        raise AccountError(f"engagement {engagement} account {account_id}: nothing was stored: {exc}") from exc
    try:
        audit.append(engagement, TOOL_KEY_ENTRY, {"op": "added", "source": source, "key_id": key_id, "replaced": replaced,
                                                       "account_sha256": bound}, check=audit.not_closed(engagement))
    except BaseException as exc:
        # A password the chain does not name would never be used; it is not left lying in the store.
        with contextlib.suppress(records.RecordError):
            records.remove_tool_key(engagement, source)
        if isinstance(exc, audit.AuditError):
            raise AccountError(f"engagement {engagement} account {account_id}: the audit chain refused the added entry, "
                               f"so no password is kept: {exc}") from exc
        raise
    return key_id


def remove(engagement: str, account_id: str, verified_scope: dict[str, Any]) -> str:
    """Remove the account's sealed password and record its key id in one `removed` entry; returns that id.

    `account_id` is an id the verified scope lists, or, for an account a later scope dropped,
    the sealed source name `knight account key list` prints, which the audit chain must name live. Refused for an
    engagement the verified scope does not name, any other text, which is not repeated, a closed engagement and an
    account that keeps no password, as osint.remove_key refuses.
    """
    if _entry(verified_scope, account_id) is None and not keystore.scope_refusal(engagement, verified_scope):
        source = _dropped(engagement, account_id)
    else:
        source = sealed_source(engagement, account_id, verified_scope)
    if audit.marker_there(engagement):
        raise _closed(engagement, account_id)
    try:
        key_id = records.tool_key_id(engagement, source)
        if key_id is None:
            raise AccountError(f"engagement {engagement} account {account_id} keeps no password, so none is removed")
        records.remove_tool_key(engagement, source)
        audit.append(engagement, TOOL_KEY_ENTRY, {"op": "removed", "source": source, "key_id": key_id},
                     check=audit.not_closed(engagement))
    except (records.RecordError, audit.AuditError) as exc:
        raise AccountError(f"engagement {engagement} account {account_id}: {exc}") from exc
    return key_id


def _dropped(engagement: str, text: object) -> str:
    """`text` as the sealed source of an account no entry of the verified scope lists, when it is an account source
    the audit chain names live; refused otherwise, in words that do not repeat it."""
    unlisted = AccountError(f"the verified scope of engagement {engagement} lists no account by the id given, and the "
                            "audit chain names no live account password by that source name, so none is removed; name "
                            "an id from the scope's accounts block or a source knight account key list prints")
    if not isinstance(text, str) or not text.startswith(PREFIX) or not records.SOURCE.fullmatch(text):
        raise unlisted
    try:
        live = toolkey.live_keys(audit.entries(engagement)).get(text)
    except audit.AuditError as exc:
        raise AccountError(f"engagement {engagement}: no password is removed, as the audit chain is not read: {exc}") from exc
    if live is None:
        raise unlisted
    return text


def _added(entries: list[dict[str, Any]], source: str, key_id: str) -> dict[str, Any]:
    """The data of the chain's last added entry of `key_id` for `source`, or {}."""
    found: dict[str, Any] = {}
    for e in entries:
        d = e.get("data")
        if e.get("kind") == TOOL_KEY_ENTRY and isinstance(d, dict) and d.get("op") == "added" and d.get("source") == source \
                and d.get("key_id") == key_id:
            found = d
    return found


def gone_at_commit(engagement: str, account_id: str, verified_scope: dict[str, Any], key_id: str,
                   entries: list[dict[str, Any]]) -> str | None:
    """Why a sign-in call's commit is refused when the verified chain `entries`, read under the commit's lock, no
    longer names the opened `key_id` live for the account's source, or None. A password
    removed or replaced after resolve opened it is then never written to the tool. The password is never spent, so
    nothing is written for it: the key id alone is checked, as toolkey.spend_at_commit checks a token's."""
    try:
        source = sealed_source(engagement, account_id, verified_scope)
    except AccountError as exc:
        return str(exc)
    if toolkey.live_keys(entries).get(source) == key_id:
        return None
    return (f"the audit chain no longer names key {key_id} live for engagement {engagement} account {account_id}: it "
            "was removed or replaced after the call opened it, so nothing signs in")


def resolve(engagement: str, account_id: str, verified_scope: dict[str, Any]) -> broker.Credential:
    """The password of the account the verified scope lists by `account_id`, opened for one call.

    The run loop opens it once the gate has allowed the call and its arguments are built, and writes it as the tool's
    one frame only after the call's start entry is written (run.execute). The file
    is opened only while the chain's last `tool_key` entry for the account's source names the key id the file holds,
    as toolkey.open_for_call and the osint lookup check it, the opened key id must be the chain's too, and that key's
    added entry must hold the account_sha256 the verified scope's entry gives now. Refused for an engagement the
    verified scope does not name, an account id it does not list, an account that keeps no password, a file whose key
    id the chain does not name or that no file holds, a key bound to another account id or target, which a later scope
    that moved the handle gives, and a file that does not open, which is one
    moved from another account or engagement or changed. The password is returned in a broker.Credential, which names
    the key id alone and which the caller zeroes, and zeroed here on every other path. A chain lock that stays held past
    its wait passes as audit.LockTimeout, as toolkey.open_for_call passes it.
    """
    source = sealed_source(engagement, account_id, verified_scope)
    where = f"engagement {engagement} account {account_id}"
    try:
        entries = audit.entries(engagement)
        live = toolkey.live_keys(entries).get(source)
        filed = records.tool_key_id(engagement, source)
    except audit.LockTimeout:
        raise
    except (audit.AuditError, records.RecordError) as exc:
        raise AccountError(f"{where}: its password is not read: {exc}") from exc
    if live is None and filed is None:
        raise AccountError(f"{where} keeps no password; add one with knight account key add")
    if live is None:
        raise AccountError(f"{where} holds key file {filed}, and no tool_key entry in the audit chain names it, so it is "
                           "never used")
    if filed is None:
        raise AccountError(f"the audit chain names key {live} for {where}, and no key file holds it; add the password "
                           "again with knight account key add")
    if filed != live:
        raise AccountError(f"the audit chain names key {live} for {where}, and its key file holds key {filed}, so it "
                           "is not used")
    if _added(entries, source, live).get("account_sha256") != _bound(engagement, account_id, _entry(verified_scope, account_id) or {}):
        raise AccountError(f"{where}: the audit chain's added entry for its key binds the password to another account "
                           "id or target than the verified scope now gives it, so it is not used; add the password "
                           "again with knight account key add")
    try:
        key_id, secret = records.open_tool_key(engagement, source)
    except records.ChainUnread as exc:
        if exc.transient:
            raise audit.LockTimeout(f"{where}: key {live} was not opened, as the audit chain's lock stayed held: "
                                    f"{exc.cause}") from exc.cause
        raise AccountError(f"{where}: key {live} does not open: {exc}") from None
    except records.RecordError as exc:
        raise AccountError(f"{where}: key {live} does not open: {exc}") from None
    handed = False
    try:
        if key_id != live:
            raise AccountError(f"the audit chain names key {live} for {where}, and its key file opened as key "
                               f"{key_id}, so it is not used")
        try:
            credential = broker.Credential(key_id, secret)
        except broker.BrokerError as exc:
            raise AccountError(f"{where}: key {live} cannot be held: {exc}") from None
        handed = True
        return credential
    finally:
        if not handed:
            secret[:] = bytes(len(secret))
