"""The test accounts a signed scope lists, read the way the gate reads them, and each account's password sealed in the
engagement's key store.

A scope's `accounts` block names test accounts: each has an id, the target it belongs to, a role, a
handle (`credential_ref`) and an optional typed sign-in step. The scope holds no password. The password is sealed in
the engagement's tool key store, the one `knight osint key` and `knight mcp key` keep keys in (records.write_tool_key
and the three functions beside it), under the source name `source_for` gives the handle. `listed` says whether a
call's account is listed for the call's target, by the planner's copy of the gate's `matches` (rules/common.py
`_matches_one`).

`add` and `remove` keep and drop one account's password and append one `tool_key` entry each, in the two shapes
osint.add_key and osint.remove_key write, so the chain names the source and the key id and never the account's role,
target or password. The added entry also holds `account_sha256` (account_sha256), the hash of the account id and its
target that the password is bound to, and for a cloud_token its kind and provider, so that close can name every cloud key
Knight was given whatever a later scope lists (cloud_keys_given). `resolve` opens it for one call, and `gone_at_commit` checks the opened key id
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
import re
from typing import Any

from knight import audit, broker, keystore, naming, records, toolkey
from knight.accountsource import LOCKOUT_DEFAULT, lockout_after
from knight.accountsource import PREFIX as PREFIX
from knight.accountsource import CLOUD_READERS, ROUTES
from knight.rules import common

# PREFIX, the start of the sealed source name every account's credential is kept under, lives in the leaf module
# accountsource, which scope.py reads without loading this one.
# The chain entry kind osint.TOOL_KEY_ENTRY names, as toolkey keeps it; tests/test_accounts_keys.py holds the two equal.
TOOL_KEY_ENTRY = toolkey.TOOL_KEY_ENTRY
# The account route's table: the profiles that take a test account's sealed credential on their standard input, one
# kind each (accountsource.ROUTES). It stands beside toolkey.PROFILES, the token table; scripts/check_repo.py STDIN_KEY_PROFILES is the two together, held
# equal by tests/test_profile.py.
# The swap profile takes two, the owner's and the actor's, as a pair of frames (container.key_feed). The
# upgrade profile takes one, as the account profile does. Each is a row of accountsource.ROUTES, whose
# rows PROFILES is.
SWAP_ROW = toolkey.Row("web", "signin", "swap")
# The seed profile takes the same two frames, and writes one canary into the
# owner's object before it reads.
SEED_ROW = toolkey.Row("web", "signin", "seed")
# The list profile takes the same two frames and reads each object as the swap does.
LIST_ROW = toolkey.Row("web", "signin", "swaplist")
UPGRADE_ROW = toolkey.Row("web", "signin", "upgrade")
# The signed-in workflow map signs in as one account in the browser: no owner, so no TWO_ACCOUNTS row,
# and no SWAP_ROW, so run.access_check does not hold it, as it reads no other account's object.
WORKFLOW_ROW = toolkey.Row("web", "playwright", "workflow")
# The same map run twice, the second time with one step left out: the same one account, signed in twice.
VARIANT_ROW = toolkey.Row("web", "playwright", "variant")
WORKFLOW_ROWS: tuple[toolkey.Row, ...] = (WORKFLOW_ROW, VARIANT_ROW)
PROFILES: tuple[toolkey.Row, ...] = tuple(toolkey.Row(lane, tool, profile) for lane, tool, profile, _ in ROUTES)
# The rows whose call names an owner beside its account and signs both in by one step (run.account_slots).
TWO_ACCOUNTS: tuple[toolkey.Row, ...] = (SWAP_ROW, SEED_ROW, LIST_ROW)
# The rows whose reads look for a marker the call names: once, or once for each object of a list.
MARKED: tuple[toolkey.Row, ...] = (SWAP_ROW, LIST_ROW)


def kind_for(row: toolkey.Row) -> str:
    """The one kind of credential the account route's row opens (accountsource.ROUTES), or KeyError for a row the table
    does not hold."""
    return {(lane, tool, profile): kind for lane, tool, profile, kind in ROUTES}[(row.lane, row.tool, row.profile)]


# The fewest bytes the password half of `<user name>:<password>` may hold. The tool splits
# the secret at its first colon, and run.account_watch searches the tool's output for that half, so a short one could
# match by chance.
PASSWORD_MIN = 8
# Why add refuses a secret out of that form, in fixed words that quote none of it.
NO_COLON = "the secret holds no colon, and it must be <user name>:<password>"
NO_USER = "the secret's user name, before its first colon, is empty"
SHORT_PASSWORD = f"the secret's password, after its first colon, is shorter than {PASSWORD_MIN} bytes"

# The kinds of credential an accounts entry names (the scope schema's credential_kind; an entry with none holds a
# password). Each reader opens its own kind alone: a sign-in takes a password,
# caldera-import a caldera_key, and the emulate lane's invoke-atomic an ssh_key, `<user name>:<key>`, the key an
# unencrypted Ed25519 private key in OpenSSH form, encoded in base64url without padding on one line, so
# records.check_key's rule holds it as it is. A caldera_key is
# a Caldera server's API key alone, with no user name and no colon form:
# records.check_key's rule is its whole form, 16 to 4096 bytes of printable ASCII with none of TOOL_KEY_REFUSED,
# so no space, line end or zero byte reaches the `KEY` header and the watch searches the output for a key long enough
# not to match by chance. A cloud_token is one cloud provider's token alone, a real account's too, and its entry names that
# provider in place of a target; its whole form is check_key's rule as well, and open_cloud alone asks for it.
PASSWORD, SSH_KEY, CALDERA_KEY, CLOUD_TOKEN = "password", "ssh_key", "caldera_key", "cloud_token"
KINDS = (PASSWORD, SSH_KEY, CALDERA_KEY, CLOUD_TOKEN)
# The user name an SSH session signs in as, the pattern containers/invoke-atomic/run.ps1 holds it to, never root. The signed scope's
# entry writes it as ssh_user, and add refuses a secret that holds another: the scope's signer reads the name a
# test runs as, and a key file alone never picks it.
SSH_USER = re.compile(rb"(?!root\Z)[a-z_][a-z0-9_-]{0,31}")
NOT_SSH_USER = "the secret's user name, before its first colon, is not a user name an SSH session takes, or is root"
OTHER_SSH_USER = "the secret's user name, before its first colon, is not the ssh_user the signed scope names for this account"
NOT_SSH_KEY = ("the secret's key, after its first colon, is not an unencrypted Ed25519 private key in OpenSSH form, "
               "encoded in base64url on one line")


# How each password a call handed the tool fared, as the call's closing entry says it by key id (`sign_ins`). A session alone
# proves nothing, since a page may answer a wrong password 200 with a fresh cookie, so only an account
# profile's line with no error says a login worked: IN. SESSION is a session on a line with no error from any other
# profile, UNPROVEN one on a line with any error, REFUSED a 401 or 403 to the sign-in, NO_SESSION any other reply with none, UNKNOWN nothing Knight read says.
# The one profile whose check shows that a login worked (shown); every other one waits for it.
PROVING = "account"
IN, UNPROVEN, SESSION, REFUSED, NO_SESSION, UNKNOWN = "in", "unproven", "session", "refused", "no_session", "unknown"
# The tool's error words that end a run before the sign-in in hand was sent: Knight's own, no connection, no certificate.
UNSENT = ("bad_argument", "proxy_refused", "bad_frame", "not_cookie_session", "refused", "tls_failed")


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


def ssh_user(scope: dict[str, Any], account_id: object) -> str | None:
    """The login name the scope's entry for `account_id` signs in over SSH as (its ssh_user), or None for an entry that
    names none and for an id it does not list."""
    named = (_entry(scope, account_id) or {}).get("ssh_user")
    return named if isinstance(named, str) else None


def account_sha256(account_id: str, target: str, kind: str = PASSWORD, user: str | None = None) -> str:
    """The SHA-256 an added entry binds an account's credential to: the account id and its
    target as naming.canonical_target spells it, as one compact JSON array, so a later scope that gives the handle to
    another id or another target gives another hash. A kind other than password joins the array,
    so a scope that changes an entry's kind gives another hash too, and a password's hash is the one it
    always was. So does `user`, an ssh_key entry's ssh_user, so a key added for one login name never signs in as another
    under a later scope."""
    parts = [account_id, naming.canonical_target(target)] + ([kind] if kind != PASSWORD else []) + ([user] if user is not None else [])
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def kind_of(entry: dict[str, Any]) -> str:
    """The kind of credential an accounts entry names: its credential_kind, or password when it names none."""
    kind = entry.get("credential_kind", PASSWORD)
    return kind if isinstance(kind, str) else repr(kind)


# The base64url alphabet, by byte, for b64url_into.
_B64URL = {c: n for n, c in enumerate(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")}


def b64url_into(text: memoryview) -> bytearray | None:
    """`text`, base64url with its padding left off, decoded byte by byte into a new bytearray, so no immutable copy of
    the text or of what it decodes to is made and the caller can zero the one result; None for a
    byte off the alphabet, a length no such text has, or leftover bits that are not zero, the rules run.ps1's
    ConvertFrom-Base64UrlBytes keeps. A result begun and then refused is zeroed before None is returned."""
    if len(text) < 2 or len(text) % 4 == 1:
        return None
    out = bytearray(len(text) * 3 // 4)
    acc = bits = at = 0
    for c in text:
        value = _B64URL.get(c)
        if value is None:
            out[:] = bytes(len(out))
            return None
        acc = ((acc << 6) | value) & 0xFFFF
        bits += 6
        if bits >= 8:
            bits -= 8
            out[at] = (acc >> bits) & 0xFF
            at += 1
    if acc & ((1 << bits) - 1):
        out[:] = bytes(len(out))
        return None
    return out


def _ssh_key_problem(secret: bytes | bytearray) -> str | None:
    """Why `secret` is no `<user name>:<key>` an SSH account keeps, in fixed words that quote none of it, or None.

    The key half is read through a memoryview and decoded once by b64url_into, as base64url with its padding left off,
    into one bytearray handed to the loader as it is, and zeroed before this returns, so this makes no copy of the key
    text of its own. The key is loaded with no passphrase, which an encrypted key does not pass, and must load as an
    Ed25519 key; the loaded key object the cryptography library makes holds the key until it is let go, and cannot be
    zeroed (known-gaps.md)."""
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    colon = secret.find(b":")
    if colon < 0:
        return NO_COLON
    if not SSH_USER.fullmatch(bytes(secret[:colon])):
        return NOT_SSH_USER
    with memoryview(secret) as view, view[colon + 1:] as half:
        pem = b64url_into(half)
    if pem is None:
        return NOT_SSH_KEY
    try:
        key = serialization.load_ssh_private_key(pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return NOT_SSH_KEY
    finally:
        pem[:] = bytes(len(pem))
    return None if isinstance(key, ed25519.Ed25519PrivateKey) else NOT_SSH_KEY


def _bound(engagement: str, account_id: str, entry: dict[str, Any]) -> str:
    """account_sha256 of a listed entry and the kind it names, refused in fixed words for a target that spelling
    refuses. A cloud_token names no target, so its provider stands in the target's place."""
    target = entry.get("provider" if kind_of(entry) == CLOUD_TOKEN else "target")
    try:
        if isinstance(target, str):
            return account_sha256(account_id, target, kind_of(entry), ssh_user({"accounts": [entry]}, account_id))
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


def _kind_refusal(engagement: str, account_id: str, verified_scope: dict[str, Any], kind: str) -> str | None:
    """Why the account the verified scope lists by `account_id` is refused for `kind`, or None: its entry names another
    kind."""
    named = kind_of(_entry(verified_scope, account_id) or {})
    return None if named == kind else f"engagement {engagement} account {account_id}: the signed scope names its credential as {named}"


def refuse_other_kind(engagement: str, account_id: str, verified_scope: dict[str, Any], kind: str) -> None:
    """Refuse a `kind` the account's entry does not name. The command asks this before it asks for the secret, so a credential
    is not typed or read only to be refused; add asks it again."""
    if why := _kind_refusal(engagement, account_id, verified_scope, kind):
        raise AccountError(f"{why}, and {kind} was given, so nothing was stored")


def add(engagement: str, account_id: str, secret: bytes | bytearray, verified_scope: dict[str, Any],
        kind: str = PASSWORD) -> str:
    """Keep `secret` sealed as the password of the account the verified scope lists by `account_id`, replacing an
    earlier one; returns the new key id.

    Refused, with nothing written, in this order: an engagement the verified scope does not name; an account id the
    scope's `accounts` does not list; a kind other than the one its entry names; a closed engagement; a password records.check_password refuses and any other kind records.check_key does, in fixed words;
    for a password, a secret with no colon, an empty user name before its first colon or fewer than PASSWORD_MIN bytes
    after it, and for an ssh_key one out of its form (_ssh_key_problem), while a caldera_key and a cloud_token are the key
    alone, which check_key's rule holds whole; an
    ssh_key whose user name is not the entry's ssh_user; an
    engagement that cannot have a writer card (keystore.ensure); and the account's live password given again
    (_live_secret_again) while its added entry binds it to the account_sha256 bound now, since a second added entry
    would read as a new password. The same password under another binding, which a later scope that moved the handle
    gives, is written, so the new binding is recorded and resolve opens it. records.write_tool_key then writes
    the sealed file under `acct-<credential_ref>`, and the chain gains one `tool_key` entry naming that source, the new
    key id, the id it replaced and the account_sha256 the password is bound to, with the kind and the provider of a
    cloud_token, and nothing of the account's role, target or password in the clear. A chain that refuses the
    entry leaves no key file behind, as osint.add_key does. The caller zeroes `secret`.
    """
    source = sealed_source(engagement, account_id, verified_scope)
    refuse_other_kind(engagement, account_id, verified_scope, kind)
    if audit.marker_there(engagement):
        raise _closed(engagement, account_id)
    try:
        (records.check_password if kind == PASSWORD else records.check_key)(secret)
        colon = secret.find(b":")
        if kind == SSH_KEY:
            form = _ssh_key_problem(secret)
            if form is None and bytes(secret[:colon]) != (ssh_user(verified_scope, account_id) or "").encode():
                form = OTHER_SSH_USER
        elif kind in (CALDERA_KEY, CLOUD_TOKEN):
            form = None  # the key alone: check_key's rule, just run, is its whole form
        else:
            form = NO_COLON if colon < 0 else NO_USER if colon == 0 else SHORT_PASSWORD if len(secret) - colon - 1 < PASSWORD_MIN else None
        if form is not None:
            raise records.RecordError(form)
    except records.RecordError as exc:
        raise AccountError(f"engagement {engagement} account {account_id}: the {kind} is refused and nothing was "
                           f"stored: {exc}") from None
    entry = _entry(verified_scope, account_id) or {}
    bound = _bound(engagement, account_id, entry)
    cloud = {"kind": kind, "provider": entry.get("provider")} if kind == CLOUD_TOKEN else {}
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
                                                       "account_sha256": bound, **cloud}, check=audit.not_closed(engagement))
    except BaseException as exc:
        # A password the chain does not name would never be used; it is not left lying in the store.
        with contextlib.suppress(records.RecordError):
            records.remove_tool_key(engagement, source)
        if isinstance(exc, audit.AuditError):
            raise AccountError(f"engagement {engagement} account {account_id}: the audit chain refused the added entry, "
                               f"so no password is kept: {exc}") from exc
        raise
    return key_id


def source_of(engagement: str, account_id: str, verified_scope: dict[str, Any]) -> str:
    """The sealed source name remove takes a key from: that of the account the scope lists by `account_id`, or, for an account a
    later scope dropped, the source name given in its place, which the audit chain must name live."""
    if _entry(verified_scope, account_id) is None and not keystore.scope_refusal(engagement, verified_scope):
        return _dropped(engagement, account_id)
    return sealed_source(engagement, account_id, verified_scope)


def remove(engagement: str, account_id: str, verified_scope: dict[str, Any]) -> str:
    """Remove the account's sealed password and record its key id in one `removed` entry; returns that id.

    `account_id` is an id the verified scope lists, or, for an account a later scope dropped,
    the sealed source name `knight account key list` prints, which the audit chain must name live. Refused for an
    engagement the verified scope does not name, any other text, which is not repeated, a closed engagement and an
    account that keeps no password, as osint.remove_key refuses.
    """
    source = source_of(engagement, account_id, verified_scope)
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


def tries(call: dict[str, Any]) -> int:
    """How many times the call signs in with one password: twice for a variant (VARIANT_ROW), whose browser signs in again
    for its second run, and once for every other."""
    named = (call.get("lane"), call.get("tool"), call.get("profile"))
    return 2 if named == (VARIANT_ROW.lane, VARIANT_ROW.tool, VARIANT_ROW.profile) else 1


def _password_call(call: dict[str, Any]) -> bool:
    """Whether the call's row of the account route opens a password; a call the route does not list reads as one."""
    return all(kind == PASSWORD for lane, tool, name, kind in ROUTES if (lane, tool, name) == (call.get("lane"), call.get("tool"), call.get("profile")))


def key_ids(extra: dict[str, Any], call: dict[str, Any]) -> list[str] | None:
    """The key ids of the passwords a sign-in call opened, the account's and then its owner's, as the run loop keeps them in
    `extra`, each once for every sign-in the call makes with it (tries), or None for any other call. The call's start entry
    names them, so a call that never ends is counted too, and a variant's as the two sign-ins it may have made. None for a call that
    opens an SSH key, a Caldera key or a cloud token (_password_call): no account locks at one, and no line of its tool says a login."""
    if not _password_call(call):
        return None
    return [extra[key] for key in ("credential_key_id", "owner_credential_key_id") if key in extra for _ in range(tries(call))] or None


def flow_outcomes(key_id: str) -> dict[str, str]:
    """How the password of a signed-in workflow map or its variant fared, once Knight read the browser's record: SESSION. The
    browser prints a record only after each of its sign-ins gave a session that passed the check path (containers/browser-signin/
    workflow.py), and it never asks that path without one, so the record does not say IN: it changes no count. A call with
    no record that Knight read says nothing, and counts as every sign-in it may have made."""
    return {key_id: SESSION}


def outcomes(record: dict[str, Any], key_id: str, owner_key_id: str | None = None) -> dict[str, str]:
    """How each password fared by the tool's one line (parse.signin_v1, swap_v1, seed_v1, upgrade_v1), by key id, in the
    words above. A password the run ended before sending is left out. The owner signs in first. Only the account profile's
    line says it of one login (`check_status`), so no other says IN. Where the line cannot tell which of two sign-ins a failure cut
    short, both are UNKNOWN, which counts as a try."""
    error = record.get("error")
    got = UNPROVEN if error is not None else IN if "check_status" in record else SESSION
    if owner_key_id is None:
        steps = [(key_id, record.get("signin_status"))]
        past = record.get("session_sha256") is not None or record.get("rounds") is not None
    else:
        steps = [(owner_key_id, record.get("owner_signin_status")), (key_id, record.get("actor_signin_status"))]
        past = record.get("rounds") is not None or record.get("canary_sha256") is not None
    found: dict[str, str] = {}
    for n, (key, status) in enumerate(steps):
        after = steps[n + 1:]
        if past or any(later is not None for _, later in after):
            found[key] = got
        elif status is None:
            if error not in UNSENT:
                found[key] = UNKNOWN
                if error == "fault":
                    found |= {later: UNKNOWN for later, _ in after}
            break
        elif status in (401, 403):
            found[key] = REFUSED
            break
        elif error in ("redirect", "no_session", "second_cookie", "bad_session"):
            found[key] = NO_SESSION
            break
        elif error in UNSENT and after:
            # This one gave a session, so the connection that could not be made was the next one's.
            found[key] = got
        else:
            found |= {later: UNKNOWN for later, _ in steps[n:]}
            break
    return found


def _fared(entries: list[dict[str, Any]], key_id: str) -> list[tuple[int, int | None, str]]:
    """Each started sign-in of the verified chain that opened `key_id`: its start's number, its closing entry's or None, and
    how it fared by that entry. IN stands for a call that ended done alone; a closing entry that says nothing of its sign-ins,
    or none yet, is UNKNOWN once for each sign-in its start names, since the password may have been sent; one whose
    `sign_ins` does not name this password, as one that names none (run.passwords_unsent), says it was not sent, and is left out."""
    closed: dict[Any, tuple[int, dict[str, Any]]] = {}
    for e in entries:
        d = e.get("data")
        if e.get("kind") == "call" and isinstance(d, dict) and type(d.get("start_entry")) is int:
            closed[d["start_entry"]] = (e["seq"], d)
    found: list[tuple[int, int | None, str]] = []
    for e in entries:
        d = e.get("data")
        if e.get("kind") != audit.CALL_STARTED or not isinstance(d, dict) or not isinstance(d.get("credential_key_ids"), list) \
                or key_id not in d["credential_key_ids"]:
            continue
        ended, data = closed.get(e["seq"], (None, {}))
        said = data.get("sign_ins")
        if not isinstance(said, dict):
            found += [(e["seq"], ended, UNKNOWN)] * d["credential_key_ids"].count(key_id)
        elif key_id in said:
            word = said[key_id]
            found.append((e["seq"], ended, UNPROVEN if word == IN and data.get("status") != "done" else word))
    return found


def shown(entries: list[dict[str, Any]], key_id: str) -> bool:
    """Whether an account call of `key_id` ended done in the verified chain, so its password is shown to work."""
    return any(word == IN for _, _, word in _fared(entries, key_id))


def failed_in_a_row(entries: list[dict[str, Any]], key_id: str) -> int:
    """How many sign-ins with `key_id` have not shown a login since the last that did (IN), in the order the calls ended. One
    with no closing entry counts until a call that started after it is IN. A SESSION says nothing either way, so it changes
    nothing: a password that makes one has been shown to work before (unshown)."""
    fared = _fared(entries, key_id)
    last_end = max((ended for _, ended, word in fared if word == IN and ended is not None), default=-1)
    last_start = max((started for started, _, word in fared if word == IN), default=-1)
    return sum(started > last_start if ended is None else ended > last_end for started, ended, word in fared if word not in (IN, SESSION))


def unshown(call: dict[str, Any], verified_scope: dict[str, Any], entries: list[dict[str, Any]] | None = None) -> str | None:
    """Why a swap, a list, a seed, an upgrade or a signed-in workflow map opens no password yet, in words that name no account, or None.
    Those profiles do not show that their check refuses a visitor, so a site that answers a wrong password with a cookie would look like a login each time:
    each password the call names must first be shown to work by a done `account` call of that same key in this engagement.
    A call that opens a key or a token signs in nowhere by a password, so none is asked of it.
    An account that keeps no live key is left to resolve, which says so. `entries` is the verified chain when the caller
    holds it, under the commit's lock; a chain lock that stays held passes as audit.LockTimeout, as resolve passes it."""
    if call.get("profile") == PROVING or not _password_call(call):
        return None
    engagement = call["engagement"]
    if entries is None:
        try:
            entries = audit.entries(engagement)
        except audit.LockTimeout:
            raise
        except audit.AuditError as exc:
            return f"engagement {engagement}: no password is opened, since its audit chain is not read: {exc}"
    keys = toolkey.live_keys(entries)
    for name, words in (("account", "the call's test account"), ("owner_account", "the call's owner account")):
        if name not in call:
            continue
        try:
            live = keys.get(sealed_source(engagement, call[name], verified_scope))
        except AccountError as exc:
            return unnamed(str(exc), call)
        if live is not None and not shown(entries, live):
            return (f"engagement {engagement}: no {PROVING} call has shown that the password now kept for {words} works, and this "
                    f"profile cannot tell a login from a page that hands any visitor a session: run signin/{PROVING} for it first")
    return None


# What a refusal at the lock says before it speaks of the password: a try is any sign-in that showed no login.
NOT_ALWAYS_THE_PASSWORD = ("A call may have ended so for another reason than its password, as a page, a time limit or a container "
                           "can end one, so read how each ended before you change it")


def _locked(where: str, entry: dict[str, Any], key_id: str, entries: list[dict[str, Any]], more: int = 1) -> str | None:
    """Why no further sign-in is made with `key_id`: one fewer of its sign-ins than the signed
    entry's lockout_after have not shown a login, so one more could lock the client's account; or None. `more` is how many
    the call may make (tries): one that signs in twice needs room for both."""
    locks, failed = lockout_after(entry) or LOCKOUT_DEFAULT, failed_in_a_row(entries, key_id)
    if failed + more < locks:
        return None
    if failed + 1 < locks:
        return (f"{where}: this call signs in {more} times, {failed} sign-ins in this engagement have shown no login, or have not ended yet, "
                f"since the last that did, and the signed scope says the account locks at {locks} (lockout_after), so both could lock it: nothing "
                f"signs in. {NOT_ALWAYS_THE_PASSWORD}. A done signin/{PROVING} call starts the count again; an account that locks at {more} takes no such call")
    return (f"{where}: {failed} sign-ins in this engagement have shown no login, or have not ended yet, since the last that did, and "
            f"the signed scope says the account locks at {locks} (lockout_after), so Knight stops one before it: nothing signs in. {NOT_ALWAYS_THE_PASSWORD}. "
            "Sign in by hand first, and see that check_path is a page this account may read and a visitor may not; then take the "
            "password out with knight account key remove and give the right one, the same again if it was right, with knight "
            "account key add, which starts the count again")


def unnamed(text: str, call: dict[str, Any]) -> str:
    """`text` with the call's own account ids taken out, so a refusal's words carry none into the attempt log or the
    sanitized report: the call's entry and its sealed record name the account."""
    for key, words in (("owner_account", "the call's owner account"), ("account", "the call's test account")):
        if isinstance(call.get(key), str) and call[key]:
            text = re.sub(rf"account {re.escape(call[key])}(?![a-z0-9_-])", words, text)
    return text


def gone_at_commit(engagement: str, account_id: str, verified_scope: dict[str, Any], key_id: str,
                   entries: list[dict[str, Any]], more: int = 1) -> str | None:
    """Why a sign-in call's commit is refused when the verified chain `entries`, read under the commit's lock, no
    longer names the opened `key_id` live for the account's source, or None. A password
    removed or replaced after resolve opened it is then never written to the tool. The password is never spent, so
    nothing is written for it: the key id is checked, as toolkey.spend_at_commit checks a token's, and the count of failed
    sign-ins once more (_locked, with `more` its own), so two calls that opened one password together cannot both pass its last try."""
    try:
        source = sealed_source(engagement, account_id, verified_scope)
    except AccountError as exc:
        return str(exc)
    if toolkey.live_keys(entries).get(source) == key_id:
        return _locked(f"engagement {engagement} account {account_id}", _entry(verified_scope, account_id) or {}, key_id, entries, more)
    return (f"the audit chain no longer names key {key_id} live for engagement {engagement} account {account_id}: it "
            "was removed or replaced after the call opened it, so nothing signs in")


def resolve(engagement: str, account_id: str, verified_scope: dict[str, Any], kind: str = PASSWORD, more: int = 1) -> broker.Credential:
    """The password of the account the verified scope lists by `account_id`, opened for one call.

    The run loop opens it once the gate has allowed the call and its arguments are built, and writes it as the tool's
    one frame only after the call's start entry is written (run.execute). The file
    is opened only while the chain's last `tool_key` entry for the account's source names the key id the file holds,
    as toolkey.open_for_call and the osint lookup check it, the opened key id must be the chain's too, and that key's
    added entry must hold the account_sha256 the verified scope's entry gives now. Refused for an engagement the
    verified scope does not name, an account id it does not list, an account that keeps no password, a file whose key
    id the chain does not name or that no file holds, a key bound to another account id or target, which a later scope
    that moved the handle gives, a key whose failed sign-ins are one short of the entry's lockout_after
    (_locked, with `more` the sign-ins the call makes), before its file is opened, and a file that does not open, which is one
    moved from another account or engagement or changed. The password is returned in a broker.Credential, which names
    the key id alone and which the caller zeroes, and zeroed here on every other path. A chain lock that stays held past
    its wait passes as audit.LockTimeout, as toolkey.open_for_call passes it. A cloud_token is refused here whoever asks:
    open_cloud alone opens one, since it holds the call to the signed row of its subject first.
    """
    if kind == CLOUD_TOKEN:
        raise AccountError("a cloud_token is opened for a cloud-audit call's subject alone (open_cloud), so nothing is opened")
    return _resolve(engagement, account_id, verified_scope, kind, more)


def _resolve(engagement: str, account_id: str, verified_scope: dict[str, Any], kind: str, more: int = 1) -> broker.Credential:
    """What resolve does, of any kind: resolve calls it for every kind but a cloud_token, and open_cloud for that one."""
    source = sealed_source(engagement, account_id, verified_scope)
    if why := _kind_refusal(engagement, account_id, verified_scope, kind):
        raise AccountError(f"{why}, and this call takes a {kind}, so it is not opened")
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
        raise AccountError(f"{where}: the audit chain's added entry for its key binds the credential to another account "
                           "id, target or login name than the verified scope now gives it, so it is not used; add the credential "
                           "again with knight account key add")
    stopped = _locked(where, _entry(verified_scope, account_id) or {}, live, entries, more)
    if stopped is not None:
        raise AccountError(stopped)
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


UNNAMED_PROVIDER = "a provider the audit chain does not name"


def cloud_keys_given(engagement: str) -> list[tuple[str, str, int]]:
    """The handle, the provider and the number of keys of each sealed source the audit chain says a cloud_token was added to.

    It is read from the chain alone, never from a scope: an account a later scope dropped, or gave another handle, is still
    named, and a key removed or replaced since still counts, as removing Knight's copy ends no key at the provider. An entry that
    names no provider is said to name none (UNNAMED_PROVIDER)."""
    found: dict[tuple[str, str], set[str]] = {}
    for e in audit.entries(engagement):
        d = e.get("data")
        if e.get("kind") == TOOL_KEY_ENTRY and isinstance(d, dict) and d.get("op") == "added" and d.get("kind") == CLOUD_TOKEN:
            provider = d["provider"] if isinstance(d.get("provider"), str) and d["provider"] else UNNAMED_PROVIDER
            found.setdefault((str(d.get("source")).removeprefix(PREFIX), provider), set()).add(str(d.get("key_id")))
    return [(handle, provider, len(keys)) for (handle, provider), keys in sorted(found.items())]


def cloud_row(verified_scope: dict[str, Any], subject: Any) -> dict[str, Any] | None:
    """The one row of the verified scope's cloud_subjects whose id is `subject`, compared in lower case as the gate compares
    it, or None: no such row, more than one, a subject that is no text, or rows that are no list."""
    rows = verified_scope.get("cloud_subjects")
    found = [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str) and isinstance(subject, str)
             and r["id"].lower() == subject.lower()] if isinstance(rows, list) else []
    return found[0] if len(found) == 1 else None


def no_core() -> None:
    """The core size limit of this process at 0, before it holds a cloud token, or an AccountError: open_cloud asks it for a
    call, and knight account key add before the token is typed."""
    try:
        keystore.no_core()
    except keystore.KeystoreError as exc:
        raise AccountError(f"no cloud token is taken or opened: {exc}") from None


def open_cloud(call: dict[str, Any], verified_scope: dict[str, Any]) -> broker.Credential:
    """The token of a cloud-audit call's account, opened as resolve opens a password: the one reader of a cloud_token.

    Refused for a lane, tool and profile accountsource.CLOUD_READERS does not list, and unless the verified scope's
    cloud_subjects hold exactly one row of the call's subject (cloud_row), whose provider is that profile's and whose
    account is the call's cloud_account. The run loop calls it for those profiles alone (run.open_password), once the gate has
    allowed the call. The process's core size limit is 0 before the token is opened, since one plaintext copy, the bytes
    the decryption returned, cannot be zeroed."""
    asked = (call.get("lane"), call.get("tool"), call.get("profile"))
    provider = next((row[3] for row in CLOUD_READERS if row[:3] == asked), None)
    if provider is None:
        raise AccountError("no cloud credential is opened for this call's lane, tool and profile")
    row, account = cloud_row(verified_scope, call.get("subject")), call.get("cloud_account")
    if row is None or row.get("provider") != provider or not isinstance(account, str) or row.get("account") != account:
        raise AccountError("the signed scope's cloud_subjects give this call's subject no one row of its provider and "
                           "account, so no cloud credential is opened")
    no_core()
    return _resolve(str(call.get("engagement")), account, verified_scope, kind=CLOUD_TOKEN)
