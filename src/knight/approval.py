"""Signing and verifying per-call approvals.

An exploit or capture class call needs the operator's approval for that exact
call. `knight approve` signs the call's engagement, run, lane, tool, profile,
target, argument hash, exec hash and test account (`BOUND`), with an expiry,
the operator's name and a one-time nonce, so an edit to any of them after
signing leaves the approval for another call. A call that names no test
account signs none, and its approval covers only a call that names none: an
absent account binds as absent, so an approval signed before the account was
bound still covers the same call with no account. An account that is not an
id of the scope's id pattern (ACCOUNT_ID) is refused before anything is
signed, in a fixed sentence that quotes nothing of it, so the summary a signer
is shown can name no other account. A two-account read names a
second account, the owner whose object the account reads (`owner_account`),
bound and held to the same pattern alike. The argument hash covers
the command line the profile builds. The exec hash, `exec_sha256` (binding.py,
decision 0021), covers the rest of what the call runs: the profile file's exact bytes, the
catalog entry as it bears on the call, the tool's and the guard's images, the
isolation class, the network mode, the limits and the capabilities. Only the
harness sets it (run._execute), and `knight approve --call` takes it from a
dry run of the call, so an edit to the profile, even a comment, or to the
catalog entry, the images or the limits after signing refuses the call. An
approval signed before approvals bound the hash names none and is refused;
it lived at most `TTL_MAX_MINUTES` minutes, so nothing migrates. The signature covers
a canonical JSON encoding of every field except the signature itself, so a
field added after signing breaks it. `signature` holds the operator's signer
pair's format 2 document of kind "approval" (signer.py), and verify checks
both halves against the public pair before it reads the passkey assertion.
An approval signed before the pair, the Ed25519 half's signature in base64,
is refused as one whose signature does not match; it too lived minutes.

As with the scope, the policy gate never checks the signature. It refuses an
approval whose `signature_verified` is not true, and only `verify` here sets
that flag, after the signature checks out and every bound field matches the
call. Any value for the flag written in the file is discarded first.

When the scope lists passkey approvers, the approval also carries a passkey
assertion under `passkey`, over the same canonical bytes (decision 0013).
Verify checks it against the scope's approvers and records who signed, with
which kind of signature, whether the passkey was synced, and the SHA-256 of
the whole signature object, so the audit chain can name it.

The nonce makes an approval single use. The audit chain decides whether a
nonce was spent: the run loop spends it in the call's commit (commit.py),
under the chain's write lock, with a check that refuses a nonce the verified
chain already names, once the tool's guard is up and just before the tool
starts. A spend sits in one of two chain shapes, and every reader reads both
for ever: an `approval_spent` entry of its own, the shape an older Knight
wrote, or a `spend` object (`nonce`, `batch`, `signer`)
inside the call's `call_started` entry, the commit point's shape
the run loop writes, which holds the call's start, its plan claim and its
spend in one entry. `spends` yields both in one shape and
`spent_at` finds the entry that holds a nonce. `Ledger` records spent nonces
in a local SQLite file as a second witness, written after the chain entry: it
outlives a chain file that was replaced, and a call is refused when either one
names its nonce, so deleting the ledger or a crash between the two writes never
lets an approval run twice.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
import sqlite3
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from knight import anchor, passkey, paths, signer
from knight.scope import PasskeySigner, private_pair, public_pair

# Fields copied from the call and checked against it again on verify. A field the call does not hold is not copied,
# and verify then holds the call to the same absence: an approval with no account covers only a call with none.
# A cloud-audit call's subject and the account its subject's row names are bound too.
BOUND = ("engagement", "run_id", "lane", "tool", "profile", "target", "args_sha256", "exec_sha256", "account", "owner_account",
         "subject", "cloud_account")
REQUIRED = ("engagement", "run_id", "lane", "tool", "target", "args_sha256", "exec_sha256")
# An approval only has to bridge the operator's signature and the job claim,
# so it lives minutes. Verify enforces the cap too, so a longer expiry signed
# by some other tool with the operator's key is still refused.
TTL_DEFAULT_MINUTES = 10
TTL_MAX_MINUTES = 30
STAMP = "%Y-%m-%dT%H:%M:%SZ"
# The id a scope's test account is named by and a call names it by: the pattern of config/schemas/scope.schema.json's accounts
# `id` and of policy/gate.rego `account_id`, which tests/test_approval.py holds equal to this text. Kept here, where
# batch.py reads it too: accounts.py imports records, which imports this module, and naming.py is frozen in rule set
# web-1. Use ACCOUNT_ID.fullmatch, since a search or a match would let a trailing newline pass `$`.
ACCOUNT_ID_PATTERN = "^[a-z0-9_-]{1,64}$"
ACCOUNT_ID = re.compile(ACCOUNT_ID_PATTERN)
# The refusal of an import whose operation is not an operation id. It quotes nothing of the value.
OPERATION_REFUSED = "the call's operation is not a Caldera operation id, a UUID in lower case, so nothing is signed"
# The refusal of a call whose account is not an account id; batch.sign gives it too. It quotes nothing of the value.
ACCOUNT_REFUSED = ("the call names an account that is not an account id of 1 to 64 characters from a-z, 0-9, _ and -, "
                   "so nothing is signed")
# The refusal verify and batch.expand give such a call before they read the approval. It quotes nothing of the value.
ACCOUNT_NOT_COVERED = ("the call names an account that is not an account id of 1 to 64 characters from a-z, 0-9, _ "
                       "and -, so no approval covers it")


class ApprovalError(Exception):
    """The approval is missing, malformed, forged, spent or for another call."""


# Why sign refuses an emulate call whose `test` input is not the shape profile.ATOMIC_REF holds, quoting none of it.
TEST_REFUSED = "the call's test input is not a technique and a test guid, <technique>/<guid>, so nothing is signed"


def _now() -> datetime:
    return datetime.now(UTC)


def default_ledger() -> Path:
    return paths.home() / "approvals.db"


def unverified(approval: dict[str, Any]) -> dict[str, Any]:
    clean = copy.deepcopy(approval)
    clean.pop("signature_verified", None)
    return clean


def canonical_bytes(approval: dict[str, Any]) -> bytes:
    """The exact bytes a signature covers: every field but the signatures and the flag."""
    body = unverified(approval)
    body.pop("signature", None)
    body.pop("passkey", None)
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_json(path: Path, what: str) -> dict[str, Any]:
    """The JSON object in `path`, or an ApprovalError. The text is held to records.check_depth's cap before the parser
    reads it, as records._loads holds it, so a file nested past the cap is refused on every interpreter, whether its
    parser would raise or read it. records imports approval, so the import is made here, when the first file is read.
    The parser is signer.loads, so a name twice in one object is refused, and a RecursionError from it
    is refused as unreadable too."""
    from knight.records import check_depth

    try:
        text = path.read_text(encoding="utf-8")
        check_depth(text)
        doc = signer.loads(text)
    except (OSError, ValueError, signer.SignerError) as exc:
        raise ApprovalError(f"cannot read {what} {path}: {exc}") from exc
    if not isinstance(doc, dict):
        raise ApprovalError(f"{path} is not a JSON object")
    return doc


# A slot Knight fills once the call has started, as it stands on the command line a person signs: {resolved_ip}.
SLOT = re.compile(r"\{[a-z_.]+\}")
# The largest input member shown whole before a signature: the most a request body may hold (profiles/web/replay.send.yaml).
SHOWN_BYTES = 8192


def held_to(argv: list[str], args_sha256: str, family: int = 4, sensor: str | None = None) -> None:
    """Refuse (ApprovalError) a command line to show that is not the one `args_sha256` binds for that address family and, for a capture call,
    for the daemon of its `sensor` (run.capture_sensor), so what a person is shown and what they sign are one."""
    # Imported here: profile reads the catalog and the anchor, which this module's readers do not all need.
    from knight import profile

    if profile.args_sha256(argv, family=family, sensor=sensor) != args_sha256:
        raise ApprovalError("the command line to show is not the one the call's args_sha256 binds, so nothing is signed")


def member_lines(call: dict[str, Any]) -> list[str]:
    """What each input a call names by its SHA-256 holds, for the person who signs it: the command line shows the hash alone,
    and a hash tells a person nothing. Each member is opened and held to its hash as the run does (run.check_input_members), and
    one the run would refuse is refused here. One of SHOWN_BYTES at most is shown whole, a request body among them; a larger
    one, such as an API definition, by its size, with a word to read it first."""
    from knight import profile, run

    prof = profile.load(str(call.get("lane")), str(call.get("tool")), catalog_profile=call.get("profile") or None)
    held: dict[str, bytes] = {}
    refused = run.check_input_members(prof, prof.values(call.get("inputs") or {}), held)
    if refused is not None:
        raise ApprovalError(f"{refused}; the call would not run, so nothing is signed")
    out: list[str] = []
    for name, data in held.items():
        if len(data) > SHOWN_BYTES:
            pin = hashlib.sha256(data).hexdigest()
            out.append(f"input {name} is a file of {len(data)} bytes, SHA-256 {pin}: not shown here, so read it before you sign: it is inputs/{pin} under the Knight home")
            continue
        try:
            text, how = data.decode("utf-8"), ""
        except UnicodeDecodeError:
            text, how = data.decode("latin-1"), ", which are not UTF-8 text, so each byte stands for itself"
        out.append(f"input {name} holds {len(data)} byte{'' if len(data) == 1 else 's'}{how}{':' if data else ''}")
        out += [f"  {json.dumps(piece)}" for piece in text.splitlines(keepends=True)]
    return out


def command(argv: list[str], family: int = 4, members: Sequence[str] = ()) -> list[str]:
    """A command line as a person reads it before signing, a line for each argument: in double quotes of its own and in ASCII
    alone, so that no space hides where one ends and a character that shows as nothing, turns the line round or looks like
    another stands there by its number. Then `members` (member_lines)."""
    out = [f"it runs this command line over IPv{family}, one argument on each line:", *(f"  {json.dumps(word)}" for word in argv)]
    if any(SLOT.search(word) for word in argv):
        out.append("a word in braces is filled in as the call starts, such as the address Knight looks up")
    return [*out, *members]


def account_refused(call: dict[str, Any]) -> bool:
    """Whether `call` holds an `account` or an `owner_account` key whose value is not text that fully matches
    ACCOUNT_ID. A call with neither key holds none to refuse."""
    return any(key in call and (not isinstance(call[key], str) or ACCOUNT_ID.fullmatch(call[key]) is None)
               for key in ("account", "owner_account"))


def atomic_test(call: dict[str, Any]) -> str | None:
    """The Atomic test an emulate call names in its `test` input, which the argument hash binds and the approval holds
    nowhere else, so the signer is shown it; None for a call of another lane and
    for one that names none. A value off profile.ATOMIC_REF raises ApprovalError in TEST_REFUSED, so the line a person
    signs can hold nothing else. profile is imported here, as records is in load_json, when the first call needs it."""
    inputs = call.get("inputs")
    if call.get("lane") != "emulate" or not isinstance(inputs, dict) or "test" not in inputs:
        return None
    from knight.profile import ATOMIC_REF

    test = inputs["test"]
    if not isinstance(test, str) or ATOMIC_REF.fullmatch(test) is None:
        raise ApprovalError(TEST_REFUSED)
    return test


def caldera_operation(call: dict[str, Any]) -> str | None:
    """The Caldera operation an import call names in its `operation` input, which the argument hash binds and the approval
    holds nowhere else, so the signer is shown it; None for a call of another tool and for one that
    names none. A value off profile.OPERATION_REF raises ApprovalError in OPERATION_REFUSED, so the line a person signs
    can hold nothing else. profile is imported here, as records is in load_json, when the first call needs it."""
    inputs = call.get("inputs")
    if (call.get("lane"), call.get("tool")) != ("emulate", "caldera-import") or not isinstance(inputs, dict) or "operation" not in inputs:
        return None
    from knight.profile import OPERATION_REF

    operation = inputs["operation"]
    if not isinstance(operation, str) or OPERATION_REF.fullmatch(operation) is None:
        raise ApprovalError(OPERATION_REFUSED)
    return operation


def mismatch(document: str, field: str, held: Any, asked: Any) -> str:
    """Why a signed document whose bound `field` is not the call's does not cover it. A test account's id is not repeated,
    since a refusal's words reach the attempt log and the sanitized report; the sealed record names it."""
    if field in ("account", "owner_account"):
        return f"{document} {field} is not the one the call names"
    if field == "engagement":  # the reason goes into this engagement's chain, and the other may be another client's
        return f"{document} engagement does not match the call's"
    return f"{document} {field} {held!r} does not match the call's {asked!r}"


def summary(approval: dict[str, Any], test: str | None = None, operation: str | None = None, call: dict[str, Any] | None = None) -> str:
    """What a person sees before touching an authenticator for one call, the test account it signs in as included, the
    Atomic test an emulate call runs (`atomic_test`), worded as batch.summary words both, and the Caldera operation an
    import reads (`caldera_operation`), and for
    a seeded read that it writes, into which member of which object of `call` (profile.seed_words), and for a browser job that
    it keeps no request rate (scope.unpaced_words)."""
    from knight.profile import seed_words
    from knight.scope import unpaced_words

    writes = seed_words({**(call or {}), **{k: approval.get(k) for k in ("tool", "profile")}})
    profile = f"/{approval['profile']}" if approval.get("profile") else ""
    account = f" as account {approval['account']}" if "account" in approval else ""
    if "owner_account" in approval:
        account += f", reading what account {approval['owner_account']} owns,"
    if test is not None:
        account += f", test {test}"
    if operation is not None:
        account += f", operation {operation}"
    # A cloud-audit call's host is the provider's, the same for every subject, so its subject and account are
    # named.
    if "subject" in approval:
        account += f" reading subject {approval['subject']}"
    if "cloud_account" in approval:
        account += f" as cloud account {approval['cloud_account']}"
    if writes is not None:
        account += f" THIS CALL {writes},"
    if unpaced := unpaced_words(approval):
        account += f" THIS CALL {unpaced},"
    return (
        f"approve {approval['lane']}/{approval['tool']}{profile} on {approval['target']}{account} "
        f"for run {approval['run_id']} of {approval['engagement']}, args {approval['args_sha256'][:12]}, "
        f"exec {approval['exec_sha256'][:12]}, until {approval['expires']}"
    )


def sign(
    call: dict[str, Any],
    operator: str,
    private_key_path: Path,
    ttl_minutes: int = TTL_DEFAULT_MINUTES,
    approvers: list[dict[str, Any]] | None = None,
    passkey_signer: PasskeySigner | None = None,
    *,
    argv: list[str] | None = None,
    family: int = 4,
    members: Sequence[str] = (),
    sensor: str | None = None,
) -> dict[str, Any]:
    """Return a signed approval for exactly this call, with a passkey assertion when `approvers` are given.

    `argv` is the command line the person is shown (run.execute's dry run gives it), `family` the call's address family and
    `members` what its inputs by hash hold (member_lines) and which sensor it records on; `sensor` is that sensor's daemon id. The passkey page shows all three, and nothing is signed when `argv`
    is not what the call's args_sha256 binds (held_to)."""
    missing = [f for f in REQUIRED if not isinstance(call.get(f), str) or not call[f]]
    if missing:
        raise ApprovalError(f"call is missing {', '.join(missing)}")
    if account_refused(call):
        raise ApprovalError(ACCOUNT_REFUSED)
    test = atomic_test(call)
    operation = caldera_operation(call)
    if argv is not None:
        held_to(argv, call["args_sha256"], family, sensor)
    if not 1 <= ttl_minutes <= TTL_MAX_MINUTES:
        raise ApprovalError(f"ttl must be 1 to {TTL_MAX_MINUTES} minutes")
    approval = {f: call[f] for f in BOUND if f in call}
    approval["signed_by"] = operator
    approval["expires"] = (_now() + timedelta(minutes=ttl_minutes)).strftime(STAMP)
    approval["nonce"] = secrets.token_urlsafe(16)
    document = canonical_bytes(approval)
    approval["signature"] = signer.sign("approval", document, private_pair(private_key_path))
    if approvers:
        if passkey_signer is None:
            raise ApprovalError("the scope lists passkey approvers, so this approval needs a passkey signature")
        shown = summary(approval, test, operation, call)
        approval["passkey"] = passkey_signer(document, approvers, shown if argv is None else [shown, *command(argv, family, members)])
    return approval


def verify(approval: dict[str, Any], call: dict[str, Any], operator: str, public_key_path: Path, verified_scope: dict[str, Any] | None = None,
           pinned: anchor.Anchor | None | Literal["read"] = "read") -> dict[str, Any]:
    """Return the approval with `signature_verified: true` if, and only if, it is valid for this call.

    `verified_scope` brings the scope's passkey approvers. The harness and
    `knight gate check` always pass it; without it the approval is checked as
    one for a scope with no approvers. `pinned` is the anchor as the caller read it (passkey.settings).
    A call whose account is not an account id is refused first, in ACCOUNT_NOT_COVERED.
    """
    if account_refused(call):
        raise ApprovalError(ACCOUNT_NOT_COVERED)
    if not approval.get("signature"):
        raise ApprovalError("approval has no signature")
    document = canonical_bytes(approval)
    pair = public_pair(public_key_path)
    # Both halves of the pair, before the passkey assertion is read at all.
    try:
        signer.verify("approval", document, approval["signature"], pair)
    except signer.SignerError as exc:
        raise ApprovalError(f"approval signature does not match its contents: {exc}") from exc
    try:
        signed_by = passkey.check_document(approval, document, verified_scope, gated=True, pinned=pinned)
    except passkey.PasskeyError as exc:
        raise ApprovalError(f"approval passkey: {exc}") from exc
    if not approval.get("nonce"):
        raise ApprovalError("approval has no nonce")
    if approval.get("signed_by") != operator:
        raise ApprovalError(f"approval is signed by {approval.get('signed_by')!r}, the scope operator is {operator!r}")
    for field in BOUND:
        if approval.get(field) != call.get(field):
            raise ApprovalError(mismatch("approval", field, approval.get(field), call.get(field)))
    try:
        expires = datetime.strptime(str(approval.get("expires")), STAMP).replace(tzinfo=UTC)
    except ValueError as exc:
        raise ApprovalError("approval expiry is not a UTC timestamp") from exc
    if _now() > expires:
        raise ApprovalError(f"approval expired at {approval['expires']}")
    if expires > _now() + timedelta(minutes=TTL_MAX_MINUTES):
        raise ApprovalError(f"approval expires at {approval['expires']}, more than {TTL_MAX_MINUTES} minutes away")
    verified = unverified(approval)
    verified["signer"] = signed_by
    verified["signature_verified"] = True
    return verified


def spends(entries: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Every approval spend in the chain, oldest first, whichever entry holds it.

    Each `approval_spent` entry as written, and a view of each `call_started`
    entry that holds a `spend` object: the spend's fields with the start's run
    id, tool, target and plan, the fields an `approval_spent` entry carries,
    under the start's seq. A nonce at the top level of any other entry spends
    nothing. Audit imports this module, so the start's kind is spelled here.
    """
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == "approval_spent":
            yield entry
        elif entry.get("kind") == "call_started" and isinstance(data, dict) and isinstance(data.get("spend"), dict):
            yield {"seq": entry.get("seq"), "kind": "call_started", "data": {**data["spend"], **{k: data.get(k) for k in ("run_id", "tool", "target", "plan")}}}


def spent_at(entries: list[dict[str, Any]], nonce: str) -> int | None:
    """The seq of the audit chain entry that spent `nonce`, in either shape (`spends`), or None when no entry did.

    `entries` must come from a verified read of the chain. Audit imports this
    module, so this one never imports audit and the caller reads the chain.
    """
    for spend in spends(entries):
        data = spend.get("data")
        if isinstance(data, dict) and data.get("nonce") == nonce:
            return spend["seq"]
    return None


class Ledger:
    """Spent approval nonces, a second witness beside the audit chain, which decides.

    A nonce is spent once; the database enforces it. The run loop writes here
    after the chain's `approval_spent` entry and refuses a nonce either names.
    """

    def __init__(self, path: Path) -> None:
        # Asked before anything is created: with an anchor installed, only the pinned state folder's ledger opens.
        anchor.check_ledger(path)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.touch(mode=0o600, exist_ok=True)
        # Wait for another writer instead of failing at once when runs overlap.
        self._db = sqlite3.connect(path, isolation_level=None, timeout=30)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS spent ("
            "nonce TEXT PRIMARY KEY, engagement TEXT NOT NULL, run_id TEXT NOT NULL, spent_at TEXT NOT NULL)"
        )

    def is_spent(self, nonce: str) -> bool:
        return self._db.execute("SELECT 1 FROM spent WHERE nonce = ?", (nonce,)).fetchone() is not None

    def spend(self, approval: dict[str, Any]) -> None:
        try:
            self._db.execute(
                "INSERT INTO spent VALUES (?, ?, ?, ?)",
                (approval["nonce"], approval["engagement"], approval["run_id"], _now().strftime(STAMP)),
            )
        except sqlite3.IntegrityError as exc:
            raise ApprovalError(f"approval nonce {approval['nonce']} was already used") from exc

    def close(self) -> None:
        self._db.close()
