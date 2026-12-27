"""The signed phone callback that confirms a letter's signer has the authority to authorize the test (decision 0030, OQ6).

A letter names someone who agrees to the test on the client's behalf, and nothing in the letter proves that person may.
Before letter mode runs, the operator calls the client back on a number the client publishes (its website, a filing,
a directory; never a number the letter or its sender gave), asks whether the signer has that authority, and records
the answer with `knight authorize callback` (`record`): who confirmed it and their title, who called, the number and
where it is published, when, over which channel, and whether the authority was confirmed. The command reads the first
five from a file descriptor or asks for them on the terminal, never from its command line, which shell history and
process listings keep.

The fields that name or reach a person (PERSONAL: who confirmed, their title, who called, the number, and where it is
published, since a directory address can name someone) are kept only in one object sealed to the engagement's evidence
key with `records.store_evidence`, so they are erased when close shreds that key. Its plaintext is sorted JSON of the
engagement, a fresh random salt and those five fields; the salt keeps the hash from confirming a guessed name and number
once the key is gone. The record keeps in clear only what the decision reads (CLEAR: when, channel, outcome) and the
SHA-256 of that object, `personal_sha256`. Sealing needs only the engagement's writer card, so `record` asks
`keystore.ensure` for it before anything is signed: an engagement with no key, or one keyed under file custody, is
refused, never prompted, and the refusal names `knight evidence migrate`, which makes the key with the operator there.
Nothing that decides opens the sealed object; `records.Reader.callback_detail` opens it with the key, and
`personal_state` says for `knight authorize check`, without opening anything, whether it is sealed, missing or erased,
erased on this disk only, still waiting for a close cut short to finish, or could not be looked for, and why.

The record is one `authority_check` entry in the engagement's audit chain, signed as `audit.acknowledge` signs a lifted
pause: the operator's signer pair signs, as a callback document, a statement that names its purpose (STATEMENT) and
binds the engagement, the hash of the scope's summary (the part the owner's record covers, letter_sha256 among it), the
letter's hash, the clear fields and the salted hash, the operator and the time; when the
scope lists passkey approvers a passkey signs the same statement, held to the scope's `approval_signers`. The entry
holds the statement, the pair's format 2 document, the signer (never the passkey assertion) and those same four fields.

`held` reads it back from a verified read of the chain: of the `authority_check` entries that the operator signed
for this engagement and this letter, the confirmations for this summary and the withdrawals for any summary, the one
whose signed `when` is latest, compared as instants, wherever it sits in the chain. Every decision reads the verified
statement, never the entry's unsigned data, which must match it besides. The callback confirms the authority
of the letter's signer, so a record of a later call that did not confirm withdraws an earlier confirmation of every
summary of the letter, and a copy of an older confirmation appended after it never brings that back; when two records
give the same time, the one that did not confirm decides, so a tie never confirms. A confirmation for another summary
(a scope changed since) counts for nothing here. A statement without the purpose, or with any key a record does not
write, counts for nothing, so a scope the same key signed never reads as a callback; so does one whose fields hold
anything but the clear fields and a SHA-256, a personal field in clear among them. A confirmation in the format before
sealing (OLD_STATEMENT), which kept the personal fields in clear, counts for nothing, and `standing` names it and asks
for the call to be recorded again; it is refused, never migrated, since the chain is append-only. A withdrawal in that
format still withdraws (`_old_withdrawal`): it reads only its call time and outcome, never confirms, and the reason
never asks for it to be recorded again, so a confirmation recorded again in the current format never outruns it.
Each record is checked by its place against the chain's signer_pair entry: before it,
the Ed25519 hex of the history counts, checked by the pair's Ed25519 half; from it on, only the pair's document. A
signer_pair entry that is not the operator's pair counts no record at all, and `standing` says why.
`standing` turns that into what the harness writes for the gate under `authorization.authority_check`
(authorize.Prover.attach): letter mode runs only while it says confirmed. Internal and self_owned mode need no
callback, and admin mode waives nothing.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from knight import audit

if TYPE_CHECKING:
    from knight import signer

KIND = "authority_check"
# The purpose a callback statement names, and the keys it holds, exactly: the operator's key signs scopes too, so a scope
# that carried the callback's keys, or this purpose, still never reads as a callback record (_signed).
STATEMENT = "knight.authority_check.v2"
STATEMENT_KEYS = frozenset(("kind", "engagement", "summary_sha256", "letter_sha256", "authority_check", "operator", "time"))
# The purpose of a record in the format before the personal fields were sealed; such a record counts for nothing.
OLD_STATEMENT = "knight.authority_check.v1"
FIELDS = ("confirmed_by", "title", "called_by", "number", "published_at", "when", "channel", "outcome")
# The fields kept only in the sealed object, and the ones the statement and the chain keep in clear for the decision.
PERSONAL = ("confirmed_by", "title", "called_by", "number", "published_at")
CLEAR = ("when", "channel", "outcome")
# The key, under `authority_check`, of the SHA-256 of the sealed object, and every key `authority_check` holds.
SEALED = "personal_sha256"
SIGNED_FIELDS = frozenset((*CLEAR, SEALED))
SHA256 = re.compile(r"[0-9a-f]{64}")
CHANNELS = ("voice", "video", "in_person", "other")
OUTCOMES = ("confirmed", "not_confirmed")
CONFIRMED = "confirmed"
# A name or title, and the place the number is published, as the operator entered them: one line of printable text.
TEXT_MAX = 256
PUBLISHED_AT_MIN = 8
PUBLISHED_AT_MAX = 2048
NUMBER = re.compile(r"[0-9 +\-().]{6,20}")
# RFC 3339 with seconds and an offset, so the time is never read in the machine's own zone.
WHEN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})")
NO_KEY = "Knight was given no operator public key to check it with"


class CallbackError(Exception):
    """A phone callback record that cannot be made: a field that does not validate, the wrong mode or engagement, or a signer the scope refuses."""


def _text(name: str, value: Any, longest: int = TEXT_MAX) -> str:
    if not isinstance(value, str):
        raise CallbackError(f"{name} must be text")
    if not value.strip():
        raise CallbackError(f"{name} is empty")
    if len(value) > longest:
        raise CallbackError(f"{name} is longer than {longest} characters")
    if any(not ch.isprintable() for ch in value):
        raise CallbackError(f"{name} holds a control character; give it on one line")
    return value


def _when(value: Any, now: datetime) -> str:
    if not isinstance(value, str) or WHEN.fullmatch(value) is None:
        raise CallbackError(f"when must be an RFC 3339 time with seconds and an offset, such as 2026-10-12T09:30:00+00:00, not {value!r}")
    try:
        at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CallbackError(f"when is not a real time: {value!r}") from exc
    if at > now:
        raise CallbackError(f"when ({value}) is in the future; record the call after it was made")
    return value


def validate(fields: dict[str, Any], now: datetime | None = None) -> dict[str, str]:
    """The callback's fields, each checked; CallbackError naming the first field that does not validate.

    Names and title are non-empty single lines; the number holds digits, spaces and `+ - ( ) .` only, 6 to 20 characters
    with at least one digit; `published_at` says where the client publishes it, at least 8 characters; `when` is RFC 3339
    with an offset and not in the future; `channel` is one of CHANNELS; `outcome` is one of OUTCOMES.
    """
    if not isinstance(fields, dict):
        raise CallbackError("the callback record must be a mapping of its fields")
    unknown = sorted(str(k) for k in fields if k not in FIELDS)
    if unknown:
        raise CallbackError(f"unknown field {', '.join(unknown)}; a callback record holds {', '.join(FIELDS)}")
    missing = [f for f in FIELDS if f not in fields]
    if missing:
        raise CallbackError(f"the callback record is missing {', '.join(missing)}")
    out = {name: _text(name, fields[name]) for name in ("confirmed_by", "title", "called_by")}
    number = fields["number"]
    # The refusal never says the number back: it is a personal field, and the refusal reaches the terminal.
    if not isinstance(number, str) or NUMBER.fullmatch(number) is None or not any(ch.isdigit() for ch in number):
        raise CallbackError("number must be 6 to 20 characters of digits, spaces and + - ( ) . with at least one digit")
    out["number"] = number
    published = _text("published_at", fields["published_at"], PUBLISHED_AT_MAX)
    if len(published.strip()) < PUBLISHED_AT_MIN:
        raise CallbackError(f"published_at must say where the client publishes the number, at least {PUBLISHED_AT_MIN} characters, such as the page's address")
    out["published_at"] = published
    out["when"] = _when(fields["when"], now or datetime.now(UTC))
    if fields["channel"] not in CHANNELS:
        raise CallbackError(f"channel must be one of {', '.join(CHANNELS)}, not {fields['channel']!r}")
    out["channel"] = fields["channel"]
    if fields["outcome"] not in OUTCOMES:
        raise CallbackError(f"outcome must be one of {', '.join(OUTCOMES)}, not {fields['outcome']!r}")
    out["outcome"] = fields["outcome"]
    return out


def _auth(scope: dict[str, Any]) -> dict[str, Any]:
    auth = scope.get("authorization")
    return auth if isinstance(auth, dict) else {}


def personal_bytes(engagement: str, checked: dict[str, str]) -> bytes:
    """The plaintext of the sealed object: sorted JSON of the engagement, a fresh 32-byte salt in hexadecimal and the
    PERSONAL fields of `checked`. The salt is drawn for each record, so its hash confirms no guess of the fields."""
    doc = {"engagement": engagement, "salt": secrets.token_hex(32), **{name: checked[name] for name in PERSONAL}}
    return json.dumps(doc, sort_keys=True).encode()


def record(
    engagement: str,
    operator: str,
    private_key: Path,
    public_key: Path,
    *,
    verified_scope: dict[str, Any],
    fields: dict[str, Any],
    passkey_signer: Callable[[bytes, list[dict[str, Any]], str], Any] | None = None,
) -> dict[str, Any]:
    """Record one phone callback for the scope's summary, signed as the scope's signer policy asks; return the `authority_check` entry.

    Built as `audit.acknowledge` is. The operator's signer pair signs a statement binding the engagement, the summary
    hash, the letter's hash, the fields, the operator and the time as a callback document (`audit.sign_statement`), and
    the public pair, which the anchor pins when there is one, checks both halves before a passkey is asked. When the
    scope lists passkey approvers `passkey_signer` is asked for an assertion over the same statement, and
    `passkey.check_document` holds the pair to the scope's `approval_signers`. The settings in force and the passkey's
    counter are recorded, then the entry with the format 2 document and its signer (never the assertion, only its
    digest), behind the chain's signer_pair entry when the chain holds none yet (`audit.append_signed`). Refused
    outside letter mode, for a scope of another engagement, and for a field that does not validate, before anything is signed.

    The PERSONAL fields are sealed to the engagement's evidence key (`personal_bytes`, `records.store_evidence`) and the
    statement holds the CLEAR fields and the object's SHA-256. The writer card is asked for (`keystore.ensure`) after the
    fields validate and before anything is signed or a passkey is asked; it never unwraps the key, so nothing asks for
    the passphrase. An engagement with no key, or one keyed under file custody, is refused there. The object is kept
    once the statement is signed, before the entry is appended; when the append is refused it stays, unreadable without
    the key, until close removes the store. The append takes `audit.not_closed`, so a close that lands after the seal
    refuses the record in the closed words.
    """
    from knight import keystore, passkey, records
    from knight.authorize import summary_sha256

    if verified_scope.get("engagement") != engagement:
        raise CallbackError(f"the scope is for {verified_scope.get('engagement')!r}, not {engagement!r}")
    auth = _auth(verified_scope)
    if auth.get("mode") != "letter":
        raise CallbackError(f"a phone callback is recorded only in letter mode; this scope's authorization mode is {auth.get('mode')!r}")
    checked = validate(fields)
    try:
        keystore.ensure(engagement, scope=verified_scope)
    except keystore.KeystoreError as exc:
        raise CallbackError(f"the phone callback's personal fields are sealed to the engagement's evidence key, and it cannot be used: {exc}") from exc
    sealed = personal_bytes(engagement, checked)
    kept = {name: checked[name] for name in CLEAR} | {SEALED: hashlib.sha256(sealed).hexdigest()}
    summary = summary_sha256(verified_scope)
    said = {"kind": STATEMENT, "engagement": engagement, "summary_sha256": summary, "letter_sha256": auth.get("letter_sha256"), "authority_check": kept, "operator": operator, "time": audit._now()}
    statement = json.dumps(said, sort_keys=True).encode()
    try:
        # AnchorError passes as it is: the anchor pins another key, which is said, not that the two halves differ.
        document, _ = audit.sign_statement("callback", statement, private_key, public_key, chain=audit.entries(engagement))
    except audit.AuditError as exc:
        raise CallbackError(str(exc)) from exc
    listed = passkey.approvers(verified_scope)
    doc: dict[str, Any] = {"signature": document}
    answer = "confirmed" if checked["outcome"] == CONFIRMED else "did not confirm"
    try:
        if listed and passkey_signer is not None:
            doc["passkey"] = passkey_signer(statement, listed, f"record the phone callback that {answer} the signer's authority for scope summary {summary[:16]} on engagement {engagement}, as {operator}")
        signer = passkey.check_document(doc, statement, verified_scope, what="to record the phone callback")
        # The settings in force, recorded again when they changed since the last record, as at an approval spend.
        passkey.record_policy(engagement, passkey.settings(), force=signer.get("kind") == passkey.WEBAUTHN)
    except passkey.PasskeyError as exc:
        raise CallbackError(str(exc)) from exc
    warning = passkey.note_counter(signer)
    if warning:
        signer["counter_warning"] = warning
    try:
        records.store_evidence(engagement, sealed)
    except (records.RecordError, OSError) as exc:
        raise CallbackError(f"the phone callback's personal fields could not be sealed, so nothing was recorded: {exc}") from exc
    # A close that lands between the seal and here refuses the entry under the chain's lock, as a call's append is
    # refused, so a closed chain never ends with a callback naming sealed fields close has removed (X-seal-after-close).
    return audit.append_signed(engagement, KIND, {"operator": operator, "summary_sha256": summary, "statement": statement.decode(), "signature": document, "signer": signer,
                                                  "fields": kept}, operator, private_key, public_key, check=audit.not_closed(engagement))


def _instant(value: Any) -> datetime | None:
    """A callback's `when` as an aware time, or None when it is not one `validate` accepts."""
    if not isinstance(value, str) or WHEN.fullmatch(value) is None:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class _Key(NamedTuple):
    """The operator's public pair and where the chain's history ends (`audit.pair_place`: the seq of a signer_pair entry
    that says history true, 0 otherwise): `_said` checks each record by its place against it, never by the form of its
    stored signature."""

    pair: Any
    place: int


def _said(entry: dict[str, Any], engagement: str, key: _Key) -> dict[str, Any] | None:
    """The statement of an `authority_check` entry, once the operator signed it as a callback and it names
    `engagement`, as does the entry; None otherwise. Before a signer_pair entry that says history true the Ed25519 hex
    of the history counts, checked by the pair's Ed25519 half; from it on only the pair's format 2 document
    (`audit.statement_signed`). Its purpose is not checked here."""
    from knight import signer

    data = entry.get("data")
    if not isinstance(data, dict) or not audit.statement_signed("callback", entry, key.pair, key.place):
        return None
    try:
        said = signer.loads(data["statement"])
    except signer.SignerError:
        return None
    if not isinstance(said, dict) or said.get("engagement") != engagement or entry.get("engagement") != engagement:
        return None
    return said


def _signed(entry: dict[str, Any], engagement: str, key: _Key) -> dict[str, Any] | None:
    """The statement of an `authority_check` entry the operator's key signed for `engagement`, whose data says what it says; None otherwise.

    The statement must name the purpose STATEMENT and hold exactly STATEMENT_KEYS, so nothing else the key signed counts.
    Its `authority_check` holds exactly SIGNED_FIELDS, `personal_sha256` a SHA-256 in lower-case hexadecimal, so a
    statement with a personal field in clear counts for nothing. The sealed object is never opened here.
    """
    data = entry.get("data")
    said = _said(entry, engagement, key)
    if said is None or not isinstance(data, dict):
        return None
    if said.get("kind") != STATEMENT or set(said) != STATEMENT_KEYS:
        return None
    fields = said.get("authority_check")
    if not isinstance(fields, dict) or set(fields) != SIGNED_FIELDS or fields.get("outcome") not in OUTCOMES or data.get("fields") != fields:
        return None
    if not isinstance(fields.get(SEALED), str) or SHA256.fullmatch(fields[SEALED]) is None:
        return None
    if _instant(fields.get("when")) is None:
        return None
    if not isinstance(said.get("summary_sha256"), str) or data.get("summary_sha256") != said["summary_sha256"]:
        return None
    return said


def _old_withdrawal(entry: dict[str, Any], engagement: str, key: _Key) -> dict[str, Any] | None:
    """The statement of an `authority_check` entry in the format before sealing (OLD_STATEMENT) that the operator's key
    signed for `engagement` and that did not confirm, held to the shape Knight wrote it in: exactly STATEMENT_KEYS, its
    data's fields and summary hash the statement's, a call time `validate` accepts. None otherwise. Only its call time
    and its outcome are read, so a record in that format withdraws and never confirms."""
    data = entry.get("data")
    said = _said(entry, engagement, key)
    if said is None or not isinstance(data, dict) or said.get("kind") != OLD_STATEMENT or set(said) != STATEMENT_KEYS:
        return None
    fields = said.get("authority_check")
    if not isinstance(fields, dict) or fields.get("outcome") != "not_confirmed" or data.get("fields") != fields:
        return None
    if _instant(fields.get("when")) is None:
        return None
    if not isinstance(said.get("summary_sha256"), str) or data.get("summary_sha256") != said["summary_sha256"]:
        return None
    return said


def _pair(public_key: Path | signer.PublicPair | None) -> Any:
    """The operator's public pair from `public_key`, which the anchor pins when there is one; None without a file. The
    file or the anchor refusing it raises. A pair is taken as it is: whoever hands one over loaded it so (authorize.Prover)."""
    from knight import scope, signer

    if isinstance(public_key, signer.PublicPair):
        return public_key
    return scope.public_pair(public_key) if public_key is not None else None


def _key(entries: list[dict[str, Any]], pair: Any, engagement: str | None) -> _Key:
    """`pair` with the place of the chain's signer_pair entry, held to `engagement`, the scope's.
    AuditError when that entry is not the pair's: then no record counts, history included, rather than any being read
    with the Ed25519 half alone."""
    return _Key(pair, audit.pair_place(entries, pair, engagement))


def statement_fields(entry: dict[str, Any]) -> dict[str, Any]:
    """The `authority_check` fields of the signed statement of `entry`, a record `held` returned, which verified that
    statement: what decides is read there, never from the entry's unsigned data."""
    from knight import signer

    fields = signer.loads(entry["data"]["statement"])["authority_check"]
    return dict(fields) if isinstance(fields, dict) else {}


def _old(entries: list[dict[str, Any]], engagement: str, key: _Key) -> dict[str, Any] | None:
    """The last `authority_check` entry the operator's key signed for `engagement` in the format before sealing
    (OLD_STATEMENT), which counts for nothing; None when there is none."""
    found = None
    for entry in entries:
        if entry.get("kind") == KIND:
            said = _said(entry, engagement, key)
            if said is not None and said.get("kind") == OLD_STATEMENT:
                found = entry
    return found


def _newest(entries: list[dict[str, Any]], scope: dict[str, Any], key: _Key) -> tuple[dict[str, Any] | None, dict[str, Any] | None, dict[str, Any] | None]:
    """The record that decides for this summary, its verified statement, and the last record in the chain signed for this engagement at all.

    The one whose signed `when` is latest of the confirmations for this summary and the withdrawals (not_confirmed) for
    any summary of this engagement's letter: a withdrawal is about the letter's signer, so it holds for every summary.
    The signed time decides, never the place in the chain, so an older record appended again later decides nothing.
    On the same time a record that did not confirm wins over one that did, and of two alike the later in the chain.
    A withdrawal in the format before sealing (`_old_withdrawal`) ranks as any withdrawal does; it is not counted as
    signed for the engagement at all, so a record only in that format is never named as one for another summary.
    Everything is read from the verified statement, never from the entry's unsigned data.
    """
    from knight.authorize import summary_sha256

    engagement = str(scope.get("engagement", ""))
    summary = summary_sha256(scope)
    letter = _auth(scope).get("letter_sha256")
    found: dict[str, Any] | None = None
    found_said: dict[str, Any] | None = None
    latest: tuple[datetime, bool] | None = None
    newest_any = None
    for entry in entries:
        if entry.get("kind") != KIND:
            continue
        said = _signed(entry, engagement, key)
        if said is not None:
            newest_any = entry
        else:
            said = _old_withdrawal(entry, engagement, key)
            if said is None:
                continue
        fields = said["authority_check"]
        withdrawal = fields["outcome"] != CONFIRMED
        if said.get("letter_sha256") != letter or (said["summary_sha256"] != summary and not withdrawal):
            continue
        at = _instant(fields["when"])
        if at is None:  # _signed returns only a statement whose `when` is a time
            continue
        rank = (at, withdrawal)
        if latest is None or rank >= latest:
            found, found_said, latest = entry, said, rank
    return found, found_said, newest_any


def _later_old_confirmation(entries: list[dict[str, Any]], scope: dict[str, Any], key: _Key, after: datetime) -> tuple[dict[str, Any], str] | None:
    """The record in the format before sealing that the operator's key signed for this engagement, letter and summary,
    confirming the signer's authority for a call later than `after`, with its call time; of several, the one with the
    latest call time. It counts for nothing, and the reason names it so the operator records that call again. None
    when there is none."""
    from knight.authorize import summary_sha256

    engagement = str(scope.get("engagement", ""))
    summary = summary_sha256(scope)
    letter = _auth(scope).get("letter_sha256")
    best: tuple[datetime, dict[str, Any], str] | None = None
    for entry in entries:
        if entry.get("kind") != KIND:
            continue
        said = _said(entry, engagement, key)
        if said is None or said.get("kind") != OLD_STATEMENT or said.get("letter_sha256") != letter or said.get("summary_sha256") != summary:
            continue
        fields = said.get("authority_check")
        if not isinstance(fields, dict) or fields.get("outcome") != CONFIRMED:
            continue
        at = _instant(fields.get("when"))
        if at is not None and at > after and (best is None or at >= best[0]):
            best = (at, entry, str(fields["when"]))
    return (best[1], best[2]) if best is not None else None


def held(entries: list[dict[str, Any]], scope: dict[str, Any], public_key: Path | None) -> dict[str, Any] | None:
    """The `authority_check` entry the operator's key signed for this engagement that decides for this scope's summary, or None.

    The one whose signed `when` is latest of the confirmations for this summary and the withdrawals for any summary of
    the letter; on the same time, one that did not confirm.

    `entries` must come from a verified read of the chain. Without the operator's pair (None, a file that cannot be read,
    or one the anchor does not pin) no record counts, nor when the chain's signer_pair entry is not the pair's.
    """
    try:
        pair = _pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, not a verify: without the operator's pair no record can count
        return None
    if pair is None:
        return None
    try:
        key = _key(entries, pair, scope.get("engagement"))
    except audit.AuditError:
        return None
    return _newest(entries, scope, key)[0]


def standing(entries: list[dict[str, Any]], scope: dict[str, Any], public_key: Path | signer.PublicPair | None) -> dict[str, Any] | None:
    """What the harness writes for the gate under `authorization.authority_check` in letter mode; None in any other mode.

    `{"confirmed": True, "entry": seq, "at": when}` while the record that decides for this summary (`held`) confirms the signer's
    authority, else `{"confirmed": False, "reason": ...}` saying why: no key, a key that cannot be used, no record, a
    record only for another summary, a confirmation in the format before sealing (named, with the call to be recorded
    again), or a record that did not confirm, for this summary or another of the letter, in either format. When that is
    a withdrawal in the old format and a confirmation in that format has a later call time, the reason names that
    confirmation too, which counts for nothing, so the operator records that call again. Everything is read from the
    verified statement. `entries` must come from a verified read.
    """
    from knight.authorize import summary_sha256

    if _auth(scope).get("mode") != "letter":
        return None
    if public_key is None:
        return {"confirmed": False, "reason": NO_KEY}
    try:
        pair = _pair(public_key)
    except Exception as exc:  # noqa: BLE001 - loading the key, not a verify: the anchor or the file refuses it, nothing counts, and the reason says why
        return {"confirmed": False, "reason": f"the operator's public key cannot be used: {exc}"}
    try:
        key = _key(entries, pair, scope.get("engagement"))
    except audit.AuditError as exc:
        return {"confirmed": False, "reason": f"no phone callback record counts, since {exc}"}
    found, said, newest = _newest(entries, scope, key)
    summary = summary_sha256(scope)[:16]
    if found is None and newest is not None:
        return {"confirmed": False, "reason": f"the phone callback recorded at audit chain entry {newest['seq']} is for another summary of the scope, so it does not count for this scope's summary {summary}"}
    if found is None or said is None:
        old = _old(entries, str(scope.get("engagement", "")), key)
        if old is not None:
            return {"confirmed": False, "reason": f"the phone callback recorded at audit chain entry {old['seq']} is in the old format, which kept the officer's details in the audit chain, so it counts for nothing; record the call again with knight authorize callback"}
        return {"confirmed": False, "reason": f"the audit chain holds no phone callback record for this scope's summary {summary} signed with the operator's key"}
    # The outcome, the call time and the summary are read from the verified statement, never from the entry's data.
    fields = said["authority_check"]
    if fields["outcome"] != CONFIRMED:
        elsewhere = "" if said["summary_sha256"] == summary_sha256(scope) else ", recorded for another summary of the same letter, and a withdrawal holds for every summary of the letter"
        # A withdrawal in the format before sealing still counts, so the reason never asks for it to be recorded again.
        old_format = ""
        if said["kind"] == OLD_STATEMENT:
            old_format = "; it is in the old format, which kept the officer's details in the audit chain, and a withdrawal counts in either format"
            at = _instant(fields["when"])
            later = _later_old_confirmation(entries, scope, key, at) if at is not None else None
            if later is not None:
                old_format += (f"; the phone callback recorded at audit chain entry {later[0]['seq']} confirmed it for a later call time ({later[1]}), "
                               "but it is in the old format and counts for nothing, so record that call again with knight authorize callback")
        return {"confirmed": False, "reason": f"the phone callback recorded at audit chain entry {found['seq']} did not confirm the signer's authority{elsewhere}{old_format}"}
    return {"confirmed": True, "entry": found["seq"], "at": fields["when"]}


def old(entries: list[dict[str, Any]], scope: dict[str, Any], public_key: Path | None) -> dict[str, Any] | None:
    """The record in the format before sealing that `standing` names as its reason: the last one the operator's key signed
    for the scope's engagement, when the key signed no record in the current format for it. It counts for nothing. None
    when there is no such record, or no key to check it with. `entries` must come from a verified read."""
    try:
        pair = _pair(public_key)
    except Exception:  # noqa: BLE001 - loading the key, not a verify: without the operator's pair no record is read as one
        return None
    if pair is None:
        return None
    try:
        key = _key(entries, pair, scope.get("engagement"))
    except audit.AuditError:
        return None
    if _newest(entries, scope, key) != (None, None, None):
        return None
    return _old(entries, str(scope.get("engagement", "")), key)


def personal_state(entries: list[dict[str, Any]], entry: dict[str, Any]) -> tuple[str, str]:
    """Where the personal fields of `entry`, an `authority_check` entry from `entries` (a verified read), stand, and,
    for "unknown" alone, why: (state, why), `why` empty otherwise.

    "clear" for a record in the format before sealing, which holds them in the chain. Once the wrapped root is gone:
    "erased" when the `evidence_key` entry names no path Time Machine was not kept out of, so nothing opens them;
    "erased_here" when it names one (close._not_excluded), since a backup of that path can still hold the root. "closing"
    when the chain holds `engagement_closed` and the wrapped root is still on disk, a close cut short that running it
    again finishes. Otherwise "missing" when the key is kept and the sealed object is not, else "sealed". "unknown"
    when they could not be looked for, such as a writer card deleted, planted or held behind a lock that timed out, with
    the refusal's sentence: nothing says they are missing when nothing looked. Never unwraps the key or opens the
    object: it reads the writer card and looks for the files. The record decides the same in every state but "clear",
    since the decision never reads the sealed object; a withdrawal in that format decides too.
    """
    from knight import close, keystore, records

    data = entry.get("data")
    fields: dict[str, Any] = data["fields"] if isinstance(data, dict) and isinstance(data.get("fields"), dict) else {}
    if any(name in fields for name in PERSONAL):
        return "clear", ""
    engagement = str(entry.get("engagement", ""))
    try:
        if not (records.keys_dir(engagement) / keystore.WRAPPED).exists():
            return ("erased" if close._not_excluded(entries) is None else "erased_here"), ""
        if audit.closed_entry(entries) is not None:
            return "closing", ""
        card = keystore.writer_card(engagement)
        found = records.evidence_path(engagement, card.name_key, str(fields.get(SEALED, ""))).exists()
    except (keystore.KeystoreError, records.RecordError, audit.AuditError, OSError) as exc:
        return "unknown", str(exc)
    return ("sealed" if found else "missing"), ""
