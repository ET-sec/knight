"""Records the audit chain vouches for: the one module that names Knight's evidence folders, seals records and reads them back.

Every evidence folder under $KNIGHT_HOME is named here and nowhere else. Each
engagement keeps one folder, `engagements/<engagement>.noindex/` (the suffix
keeps Spotlight out of it), holding `keys/` (its wrapped root and writer card,
which keystore.py writes and reads), `evidence/` (tool output, one sealed
object per output under a name keyed by the engagement's name key),
`runs/<run_id>/` (sealed run records), `osint/`, with `records/` (sealed
facts records) and `raw/` (sealed raw replies, under keyed names), and
`loot/` (the secrets loot.py moved out of run records, one sealed object per
handle under a keyed name), `plans/` (sealed plan files), `toolkeys/`
(each source's sealed application programming interface (API) key, one file
per source), and `notebook/` (the attacker model's last sealed note, one slot
per endpoint entry and objective text the signed scope gives the ids). One
folder stays outside it:
`reports/<engagement>/` (the reports `knight report render` wrote).

Writers hold only the engagement's writer card (keystore.writer_card), so a
process that writes evidence can never read it back: each object is sealed to
the engagement's public key (evidence.py). A writer refuses an engagement that
has no key; a run and a lookup ask keystore.ensure for one before their first
entry. Every writer returns the SHA-256 of the plaintext, so `evidence_sha256`,
`record` and `record_sha256` in the chain keep their meaning.

A call document waiting in queue.db, a source's API key and a notebook note are
the three things sealed another way, each in its own section after the writers: `seal_payload` seals it with AES-GCM under a
payload key HKDF derives from the writer card's name key (`_queue_key`, under a
label in `KEY_LABELS`), with a random nonce and associated data that binds the
engagement and the call id, and `open_payload` opens it, so whoever holds the
card opens it and nothing is unwrapped. `queue_card` reads that card through
keystore.writer_card and refuses a closed engagement. A row's target alias and
dedup key are keyed names under the name key (`queue_alias`, `queue_dedup`).
A source's API key, which a call's broker adds to the requests it forwards, is
sealed the same way under a tool key derived under its own label (`TOOL_KEY`),
with associated data that binds the engagement, the source and a random key id
(`seal_tool_key`). `write_tool_key` keeps it as `toolkeys/<source>.key`, the
key id in clear before the sealed blob, replacing an earlier key of the source;
`tool_key_id` reads the id alone, `open_tool_key` opens the key with the card
`queue_card` reads, so a closed engagement is refused, and `remove_tool_key`
takes the file away. The notebook's note is sealed the same way again, under a
key derived under its own label (`NOTEBOOK`), with associated data that binds
the engagement, the slot and what its ids name (`seal_note`). `stage_note` seals
it to a staging name and `place_note` moves it onto `notebook/<slot>.note` in
one step (`write_note` is the two), the slot the SHA-256 of the endpoint and
objective ids and of the signed endpoint entry and objective text they name
(`note_key`, `note_slot`), replacing the slot's earlier note; `take_note`
renames the slot away, so one taker gets it, then opens it with the card
`queue_card` reads and unlinks it, `open_note` opens a slot in place, and
`remove_note` and `remove_notes` take slots away. A notebook folder on the way
that cannot be opened, a link among them, refuses every take and every seal.

The writers (`store_evidence`, `store_stream`, `stage_stream` with `link_staged`,
`write_run_record`, `write_osint_record`, `keep_sealed`, `write_loot`, `write_plan`,
`write_tool_key`, `stage_note` with `place_note`, and `write_report`) are the only code
that puts files there, and the reader `open` gives is the only code that reads
them, with four exceptions: `report.lint` and `report.sign` read a report file by
the path the operator gives, which may be under `reports/`, `read_plan`
reads the sealed plan file at the path the operator gives, `tool_key_id`
and `open_tool_key` read `toolkeys/`, and `take_note` and `open_note` read `notebook/`, neither
of which the chain indexes. A change to how
these folders are read has to cover those readers too. Nothing reads the loot
store yet.

Every writer above but `write_report`, which seals nothing, seals through one
helper, `_sealing`. It takes the writer card,
which refuses a closed engagement, and makes the writer's folder below the
engagement's own folder, never that folder itself: it holds the keys, so it
exists from the key's creation until close removes it whole, and a seal after
the removal is refused and puts nothing back. Once the writer is done it reads
the closed marker again. Close writes the marker before it removes anything, so
a seal that sees no marker still has a removal to come, and one that sees it
takes back the files it created, never one it found there, and is refused in
the closed words.

A plan file is the plan document's bytes (`plan_bytes`) sealed with the writer
card under a header that names the engagement and the kind `plan`, kept as
`plans/<plan sha256>-<inputs hash, 16 characters>.plan`. `write_plan` never
unwraps a key: it seals in memory, writes a temporary name and links it into
place, so a write cut short leaves nothing at the plan's name, and a plan
already there is judged by the verified chain's `plan` entries that name it,
never by opening it. `plan_key` makes sure the engagement has a key, or can
make one, before the plan builds the graph from the chain and before the
advisor is asked: an engagement with no key gets one from `keystore.ensure`
under file custody, as a first run does, so the `evidence_key` entry comes
before the first `plan` entry and is its head, unless an internal mode scope's
administrator range entry lands after it; under passphrase custody an
engagement with no key yet is refused with nothing spent. `plan.make` then
refuses claimed work from the chain `plan_key` read, before the advisor is
asked and before a file is written, and when a plan file is written and its
record is refused, `remove_plan` takes the file back. The chain's `plan` entry
names the file and holds `file_sha256`, the SHA-256 of the plaintext sealed, and
`read_plan` opens a file only through a verified `plan` entry that names it,
against that hash; it takes the engagement from the file's header, a path anywhere on disk, and refuses in one
RecordError line, in this order: unreadable or not a regular file, a plaintext
plan, not a sealed plan (a header that cannot be read, or that names an
engagement that cannot name a folder), a closed engagement, a chain that is
missing or broken, a file no verified `plan` entry of the header's engagement
names (before that engagement's key is unwrapped), an engagement that still
waits for `knight evidence migrate` (refused with that command), the key not
available here, a file that does not open to the hash, a document that is not
valid JSON. A plan an older Knight wrote is plaintext and is refused;
`plaintext_plans` names that old folder for `knight engagement close` alone
and nothing reads it. The chain's `plan` entry, `knight plan --json` and
the `--calls-out` file stay plaintext.

`open(engagement)` returns a Reader. The first time it opens an object it
unwraps the engagement's root through custody (keystore.unwrapped), once per
process, so a passphrase is asked at most once per command; a reader that
opens nothing asks for nothing. Each object is decrypted, then its plaintext
checked against the hash the verified chain holds. Without the key the reader
raises RecordError naming the evidence key as unavailable. An engagement whose
chain names records written before it had a key, or whose own folders of the
plaintext layout still hold raw replies, loot or key files, and whose chain
holds no `evidence_migrated` entry, is refused with the command that seals them,
`knight evidence migrate`: no reader opens the plaintext layout, and only the
functions that seal it for the migration (the last section here) read it.

The engagement's audit chain is the index. It is read once and verified,
and every finished call in it names its run record and that record's
SHA-256. `Reader.vouched_records` reads exactly the records the chain names:
a record the chain does not name is never read, and a record whose plaintext
no longer matches its hash, whose shape is wrong, or that disagrees with its
chain entry (engagement, run, target or evidence hash) stops the reader.
`Reader.evidence_digest` checks a record's stored evidence the same way, and
`Reader.evidence_bytes` makes that check and then hands a call's stored tool
output back in the clear, under a size cap its caller gives. It has six
callers: report lint (rules 10, 13 and 14), the quarantined reader (reader.py), the run
loop's `capture_member`, which hands a stored capture to the call that reads
it, and in artifacts.py the function that hands an artifact the operator added to the one
call the gate allowed on it, and `take`, which cuts the files of a package out of the output that holds
them, and `knight output` (kept.py), which shows an operator the output of a tool Knight has no reader for. tests/test_records.py names each place that may call it. No other code in Knight unseals a call's stored
tool output and keeps its bytes: `Reader.query_detail` and `Reader.callback_detail` open other
objects of the same store, and `Reader.sealed` a raw OSINT reply.
`Reader.vouched_osint` does the same for OSINT facts records, and
`Reader.callback_detail` opens a phone callback's sealed personal fields
against the hash its `authority_check` entry holds. Editing or
planting a record alone therefore cannot add, change or hide a fact. Someone
who can also rewrite or truncate the chain can, until the chain head is
anchored outside the machine (docs/threat-model.md 4.7, Gap). The chain itself
(`chain`, `counted`) needs no key, so `knight audit verify` and `knight audit
show` work without one.

The attack graph, `knight findings`, `knight pages`, `knight assets`,
`knight osint list`, the verifier and the report read through this module.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from knight import accountsource, approval, audit, canary, evidence, keystore, naming, paths
from knight.queuestore import CALL_ID, SEALED_PREFIX

RECORD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\.json")
# What a chain entry says in place of a typed value that holds a secret (loot.TYPED, loot.withhold).
TYPED_SECRET = "<a typed value that holds a secret>"
# What it says in place of all a call typed when the search for secrets in it raised (loot.UNSEARCHED).
UNSEARCHED = "<left out, as the search for secrets in it failed>"
# The name report.write gives a rendered report: the head it is pinned at, its tier and the start of its SHA-256.
REPORT_NAME = re.compile(r"at[0-9]{1,12}-[a-z]{1,16}-[0-9a-f]{12}\.md")
# The name osint._keep_facts gives a facts record: its time stamp and the source.
OSINT_RECORD_NAME = re.compile(r"[0-9TZ]+-[a-z0-9_-]+\.json")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The audit chain kind of an OSINT facts entry (osint.FACTS).
OSINT_FACTS = "osint_facts"
# The audit chain kind `knight evidence migrate` appends once it has sealed an engagement's plaintext records.
MIGRATED = "evidence_migrated"
# The kind each sealed object names in its header (evidence.Header): tool output, a run record, a facts record.
EVIDENCE, RUN, FACTS = "evidence", "run", "facts"
# The kinds of an OSINT raw reply and of one secret loot.py moved out of a record.
RAW, LOOT = "raw", "loot"
# A loot handle as loot.handle makes it.
LOOT_HANDLE = re.compile(r"L-[0-9a-f]{12}")
# The folder of an engagement's sealed plan files, and the kind a sealed plan names in its header (decision.PLAN).
PLANS, PLAN = "plans", "plan"

# How deep a record's JSON may nest before the reader refuses it. A real record is a handful deep; this cap
# only stops a crafted blob built to exhaust a parser. The refusal must not depend on the interpreter: CPython
# 3.12's json raises RecursionError on very deep nesting, but 3.14's parser does not, so the cap is enforced here.
MAX_JSON_DEPTH = 100
# The characters the depth scan visits: quotes, the backslash that escapes inside a string, and the four brackets.
# finditer skips everything else, so filler between them costs the scan little.
_JSON_STRUCTURE = re.compile(r'["\\\[\]{}]')


def _loads(raw: bytes | str) -> Any:
    """json.loads, but a document nested deeper than MAX_JSON_DEPTH is refused with a ValueError before parsing,
    so over-deep records are refused the same way on every interpreter. Every caller already catches ValueError:
    the record, query detail, callback detail and loot readers report it as 'not a JSON document', read_plan as
    'cannot read plan', and the stderr lookup returns None, so the cap needs no new handling at the call sites.

    Knight writes every record as UTF-8, so the bytes are decoded as UTF-8 (one leading byte order mark dropped,
    as parse.utf8 allows) and both the scan and the parser read that one text. json.loads of bytes would instead
    detect UTF-16 or UTF-32 and decode differently from a byte scan, which a crafted blob could use to slip real
    brackets past the cap; decoding first closes that. A blob that is not UTF-8 raises UnicodeDecodeError, a
    ValueError, and a wide-encoded blob that happens to decode leaves NUL characters the parser refuses."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    text = text.removeprefix("﻿")
    check_depth(text)
    return json.loads(text)


def check_depth(text: str, cap: int = MAX_JSON_DEPTH) -> None:
    """Raise ValueError when the JSON in `text` nests deeper than `cap`. Brackets inside strings do not count."""
    depth = 0
    in_str = False
    escaped_at = -1  # index of the one character a preceding backslash escapes inside a string
    for match in _JSON_STRUCTURE.finditer(text):
        i = match.start()
        char = text[i]
        if in_str:
            if i == escaped_at:  # this character is escaped, so it is literal, not a quote or backslash
                continue
            if char == "\\":
                escaped_at = i + 1
            elif char == '"':
                in_str = False
            continue
        if char == '"':
            in_str = True
        elif char in "[{":
            depth += 1
            if depth > cap:
                raise ValueError(f"JSON nests deeper than {cap} levels")
        elif char in "]}":
            depth -= 1


def _readable(kind: str, name: str, raw: bytes) -> None:
    """Refuse to seal a JSON record the reader would refuse, so nothing Knight writes is unreadable later."""
    try:
        check_depth(raw.decode("utf-8"))
    except ValueError as exc:
        raise RecordError(f"{kind} {name} is not written: {exc}, so Knight could not read it back") from exc


class RecordError(Exception):
    """A record or its evidence cannot be read from what the audit chain vouches for."""


class ChainUnread(RecordError):
    """The writer card could not be matched because the engagement's audit chain could not be read (`queue_card`):
    `transient` when its lock was held past the wait (audit.LockTimeout), else the chain does not verify. `cause` is
    the chain's own error, which is also the exception's cause chain."""

    def __init__(self, message: str, cause: Exception) -> None:
        super().__init__(message)
        self.cause = cause
        self.transient = isinstance(cause, audit.LockTimeout)


def _chain_fault(exc: BaseException) -> Exception | None:
    """The audit.AuditError under `exc`, itself or along its causes, or None."""
    seen: BaseException | None = exc
    while seen is not None:
        if isinstance(seen, audit.AuditError):
            return seen
        seen = seen.__cause__
    return None


# --- where things live ------------------------------------------------------------


def home() -> Path:
    """$KNIGHT_HOME: the folder that holds the approvals ledger, as audit._home reads it."""
    return approval.default_ledger().parent


def evidence_path(engagement: str, name_key: bytes, digest: str) -> Path:
    """Where the engagement keeps the evidence whose plaintext SHA-256 is `digest`: a name keyed by its name key."""
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise RecordError(f"evidence name {digest!r} is not a SHA-256 in lower-case hexadecimal")
    return engagement_dir(engagement) / "evidence" / evidence.name(name_key, EVIDENCE, digest)


def run_dir(engagement: str, run_id: str) -> Path:
    """The folder that holds one run's records in one engagement."""
    if not isinstance(run_id, str) or not paths.safe_id(run_id):
        raise RecordError(f"run id {run_id!r} cannot name a directory")
    return engagement_dir(engagement) / "runs" / run_id


def osint_dir(engagement: str) -> Path:
    """The folder that holds one engagement's OSINT facts records and raw replies."""
    return engagement_dir(engagement) / "osint"


def loot_dir(engagement: str) -> Path:
    """The folder that holds one engagement's loot: one sealed object per secret loot.py moved out of a record."""
    return engagement_dir(engagement) / "loot"


def loot_path(engagement: str, name_key: bytes, handle: str) -> Path:
    """Where the engagement keeps the secret under `handle`: a name keyed by its name key, so the handle is not on disk."""
    if not isinstance(handle, str) or not LOOT_HANDLE.fullmatch(handle):
        raise RecordError(f"loot handle {handle!r} is not L- and 12 lower-case hexadecimal characters")
    return loot_dir(engagement) / evidence.name(name_key, LOOT, hashlib.sha256(handle.encode("ascii")).hexdigest())


def report_dir(engagement: str) -> Path:
    """The folder that holds one engagement's rendered reports, owner-only."""
    if not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / "reports" / engagement


def engagement_dir(engagement: str) -> Path:
    """The folder that holds one engagement's sealed store and keys. The `.noindex` suffix keeps Spotlight out of it."""
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / "engagements" / f"{engagement}.noindex"


def plans_dir(engagement: str) -> Path:
    """The folder that holds one engagement's sealed plan files, which only write_plan writes and read_plan reads."""
    return engagement_dir(engagement) / PLANS


def keys_dir(engagement: str) -> Path:
    """The folder that holds one engagement's wrapped root and writer card, which keystore.py writes and reads."""
    return engagement_dir(engagement) / "keys"


def engagements_dir() -> Path:
    """The folder that holds every engagement's sealed store, which migrate keeps out of Time Machine and doctor checks."""
    return home() / "engagements"


# --- writers ----------------------------------------------------------------------


def _card(engagement: str) -> keystore.WriterCard:
    """The card a writer seals with; refused once the engagement is closed, even when this process holds the card from
    before the close, so a writer that outlived close never puts its purged store back."""
    try:
        if audit.marker_there(engagement):
            raise keystore.KeystoreError(_closed(engagement))
        return keystore.ensured(engagement)
    except (keystore.KeystoreError, audit.AuditError) as exc:
        raise RecordError(f"nothing can be sealed for engagement {engagement!r}: {exc}") from exc


def _closed(engagement: str) -> str:
    try:
        shut = audit.closed_entry(audit.entries(engagement))
    except audit.AuditError:
        shut = None
    if shut is not None:
        return audit.closed_refusal(engagement, shut)
    return f"engagement {engagement} is closed ({audit.closed_path(engagement)}); reopening it needs a new engagement id"


@dataclass
class _Seal:
    """What one seal holds: the writer card it took, the files this call created and the folders it made."""

    card: keystore.WriterCard
    folder: Path | None
    created: list[tuple[Path, tuple[int, int], bool]] = field(default_factory=list)
    made: list[Path] = field(default_factory=list)

    def own(self, path: Path, private: bool = False) -> None:
        """Note a file this call created, by its device and inode, so a file put at the name since is never taken back.

        `private` marks a name no other call can know, a temporary file. Any other name is shared once it is there: the
        store keeps identical bytes once, so another writer may already have found it and named it in the chain, and a
        tool key has already replaced the one before it. An open engagement keeps a shared name whatever fails after it."""
        there = os.stat(path, follow_symlinks=False)
        self.created.append((path, (there.st_dev, there.st_ino), private))


def _closed_refusal(engagement: str, why: str) -> str:
    """The refusal of a seal: in the closed words once the engagement's closed marker is there, else `why`."""
    if audit.marker_there(engagement):
        why = _closed(engagement)
    return f"nothing can be sealed for engagement {engagement!r}: {why}"


def _leaf(engagement: str, folder: Path, made: list[Path]) -> None:
    """Make `folder` and each level between it and the engagement's own folder, owner-only, never the engagement's
    folder itself, and add each level this call made to `made`.

    The engagement's folder holds its keys (keys_dir), so it exists from the key's creation until close removes it
    whole. A seal that makes only the levels below it is refused once close has removed it and puts nothing back;
    paths.private_dir, which makes every missing level, once put a closed engagement's folder back.
    """
    top = engagement_dir(engagement)
    if not top.is_dir():
        raise RecordError(_closed_refusal(engagement, f"its folder {top} is missing"))
    level = top
    for part in folder.relative_to(top).parts:
        level = level / part
        try:
            level.mkdir(mode=0o700)
        except FileExistsError:
            continue
        except FileNotFoundError:
            raise RecordError(_closed_refusal(engagement, f"its folder {top} was removed")) from None
        made.append(level)


def _gone_or_full(exc: OSError) -> bool:
    return exc.errno in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST)


def _take_back(engagement: str, seal: _Seal) -> None:
    """Remove the files this seal created, never a file it found: in an open engagement only its private names, once
    the engagement is closed every file it created, and its folders too.

    A close running at the same time may remove a name or a folder first, and another late seal may have a file in a
    folder this one made, so a name already gone or a folder not empty is passed over. Folders are removed only once
    the engagement is closed, while empty and never as a tree, and then an empty leaf whoever made it, since two late
    seals may each have made one level of it. An open engagement keeps them.
    """
    shut = audit.marker_there(engagement)
    for path, mine, private in reversed(seal.created):
        if not (shut or private):
            # In an open engagement a shared name stays: another writer may hold it (`own`).
            continue
        try:
            there = os.stat(path, follow_symlinks=False)
            if (there.st_dev, there.st_ino) == mine:
                path.unlink()
        except OSError as exc:
            if not _gone_or_full(exc):
                raise
    if not shut:
        # An open engagement keeps its folders: a write that failed in one leaves it for the next.
        return
    levels = set(seal.made)
    if seal.folder is not None:
        top = engagement_dir(engagement)
        level = seal.folder
        while level != top and top in level.parents:
            levels.add(level)
            level = level.parent
    for level in sorted(levels, key=lambda p: len(p.parts), reverse=True):
        try:
            level.rmdir()
        except OSError as exc:
            if not _gone_or_full(exc):
                raise


@contextlib.contextmanager
def _sealing(engagement: str, folder: Path | None,
             card: Callable[[str], keystore.WriterCard] | None = None) -> Iterator[_Seal]:
    """The one way a writer seals a file under the engagement's folder.

    It takes the writer card (`_card`, or `card` for the tool keys and the notebook), which refuses a closed engagement, then makes
    `folder`'s levels below the engagement's own folder (`_leaf`); a writer that opens its folders itself passes None
    and adds what it made to `made`. The writer notes each file it creates (`own`), and never a name it found
    already there, since the store keeps identical bytes once. Once the writer is done, the closed marker is looked at
    again (audit.marker_there, by lstat, so a link or a marker that cannot be looked at counts as there):
    close writes it before it removes anything, so a seal that sees no marker has a removal still to come, and one that
    sees it takes back what it created and is refused in the closed words. A writer that fails on any path takes back
    what it created too, in a `finally`, and an OSError raised once the engagement is closed is refused in those words.
    """
    seal = _Seal((card or _card)(engagement), folder)
    try:
        if folder is not None:
            _leaf(engagement, folder, seal.made)
        yield seal
        if audit.marker_there(engagement):
            raise RecordError(_closed_refusal(engagement, "it is closed"))
    except BaseException as exc:
        _take_back(engagement, seal)
        if isinstance(exc, OSError) and audit.marker_there(engagement):
            raise RecordError(_closed_refusal(engagement, "it is closed")) from exc
        raise


def _seal(card: keystore.WriterCard, kind: str, data: bytes) -> bytes:
    return evidence.seal(card.public_key, evidence.Header(card.engagement, kind), data, suite=card.suite)


def store_evidence(engagement: str, data: bytes) -> str:
    """Keep tool output sealed to the engagement's key, owner-only; returns its plaintext SHA-256. Identical output is kept once per engagement."""
    digest = hashlib.sha256(data).hexdigest()
    with _sealing(engagement, engagement_dir(engagement) / "evidence") as seal:
        path = evidence_path(engagement, seal.card.name_key, digest)
        if not path.exists():
            try:
                paths.write_private(path, _seal(seal.card, EVIDENCE, data))
                seal.own(path)
            except FileExistsError:
                pass
    return digest


def store_stream(engagement: str, chunks: Iterable[bytes]) -> str:
    """Keep tool output that arrives in `chunks` sealed to the engagement's key, owner-only, holding at most one chunk
    of plaintext; returns its plaintext SHA-256. Identical output is kept once per engagement, as store_evidence keeps it.

    The plaintext hash, and so the keyed name, is known only once the last chunk is in, so the object is sealed
    (evidence.Writer) into a temporary file in the evidence folder first: new, mode 0600, under a dot name nobody can
    predict (tempfile.mkstemp opens it with O_CREAT and O_EXCL) and that no keyed name, which is hexadecimal, can
    take. Once flushed it is linked to its keyed name, and a link never replaces a name that exists, so an object
    already kept stays as it is. The temporary name is removed on every path, a source or a disk that fails included,
    so a stream cut short leaves nothing at a keyed name and only a crash leaves the temporary file, which holds sealed
    bytes; nothing reads the evidence folder by listing it, and closing the engagement removes it whole.
    """
    folder = engagement_dir(engagement) / "evidence"
    with _sealing(engagement, folder) as seal:
        card = seal.card
        fd, name = tempfile.mkstemp(dir=folder, prefix=".stream.", suffix=".part")
        temp = Path(name)
        try:
            with os.fdopen(fd, "wb") as fh:
                writer = evidence.Writer(card.public_key, evidence.Header(card.engagement, EVIDENCE), fh.write, suite=card.suite)
                for chunk in chunks:
                    writer.write(chunk)
                digest = writer.close()
                fh.flush()
                paths.flush(fh.fileno())
            target = evidence_path(engagement, card.name_key, digest)
            try:
                os.link(temp, target, follow_symlinks=False)
                seal.own(target)
            except FileExistsError:
                pass
        finally:
            temp.unlink(missing_ok=True)
        paths.fsync_dir(folder)
    return digest


@dataclass(frozen=True)
class Staged:
    """A member stage_stream sealed under a temporary name, waiting for link_staged to give it its keyed name, or for
    discard_staged to remove it."""

    engagement: str
    digest: str
    temp: Path
    path: Path
    folder: Path


def stage_stream(engagement: str, chunks: Iterable[bytes]) -> Staged:
    """Seal tool output that arrives in `chunks` into a temporary file as store_stream does, and stop there: nothing
    has the keyed name until link_staged gives it, so a member read from a stream whose final frame has not yet arrived
    is kept under the dot name only.

    The temporary file is sealed, flushed and mode 0600 as store_stream's is, and removed on any failure here, a source
    or a disk that fails included. Once this returns, the caller links it (link_staged) or removes it (discard_staged)
    on every path; only a crash leaves it, as it leaves store_stream's.
    """
    folder = engagement_dir(engagement) / "evidence"
    with _sealing(engagement, folder) as seal:
        card = seal.card
        fd, name = tempfile.mkstemp(dir=folder, prefix=".stream.", suffix=".part")
        temp = Path(name)
        seal.own(temp, private=True)
        with os.fdopen(fd, "wb") as fh:
            writer = evidence.Writer(card.public_key, evidence.Header(card.engagement, EVIDENCE), fh.write, suite=card.suite)
            for chunk in chunks:
                writer.write(chunk)
            digest = writer.close()
            fh.flush()
            paths.flush(fh.fileno())
        staged = Staged(engagement, digest, temp, evidence_path(engagement, card.name_key, digest), folder)
    return staged


def link_staged(staged: Staged) -> str:
    """Give a member stage_stream sealed its keyed name and remove the temporary one; returns its plaintext SHA-256.

    A link never replaces a name that exists, so an object already kept stays as it is, as store_stream keeps it. An
    engagement closed since the member was staged is refused (RecordError) and the temporary file removed, so a writer
    that outlived close never puts its purged store back. The temporary name is removed on every path.
    """
    try:
        with _sealing(staged.engagement, staged.folder) as seal:
            try:
                os.link(staged.temp, staged.path, follow_symlinks=False)
                seal.own(staged.path)
            except FileExistsError:
                pass
    finally:
        staged.temp.unlink(missing_ok=True)
    paths.fsync_dir(staged.folder)
    return staged.digest


def discard_staged(staged: Staged) -> None:
    """Remove a member stage_stream sealed and nothing linked; a member already linked or removed is left as it is."""
    staged.temp.unlink(missing_ok=True)

def write_run_record(engagement: str, run_id: str, name: str, raw: bytes) -> tuple[Path, str]:
    """Write a new run record sealed and owner-only; returns its path and the SHA-256 of its plaintext, hashed in memory."""
    if not RECORD_NAME.fullmatch(name):
        raise RecordError(f"run record name {name!r} is not a plain file name")
    _readable("run record", name, raw)
    folder = run_dir(engagement, run_id)
    with _sealing(engagement, folder) as seal:
        path = folder / name
        paths.write_private(path, _seal(seal.card, RUN, raw))
        seal.own(path)
    return path, hashlib.sha256(raw).hexdigest()


def write_osint_record(engagement: str, name: str, raw: bytes) -> tuple[Path, str]:
    """Write a new OSINT facts record sealed and owner-only; returns its path and the SHA-256 of its plaintext."""
    if not OSINT_RECORD_NAME.fullmatch(name):
        raise RecordError(f"OSINT record name {name!r} is not a time stamp and a source")
    _readable("OSINT record", name, raw)
    folder = osint_dir(engagement) / "records"
    with _sealing(engagement, folder) as seal:
        path = folder / name
        paths.write_private(path, _seal(seal.card, FACTS, raw))
        seal.own(path)
    return path, hashlib.sha256(raw).hexdigest()


def write_report(engagement: str, name: str, raw: bytes) -> Path:
    """Keep a rendered report owner-only under `report_dir`. The same bytes under the same name are kept once; other bytes are refused."""
    if not REPORT_NAME.fullmatch(name):
        raise RecordError(f"report name {name!r} is not a head, a tier and a hash")
    path = paths.private_dir(report_dir(engagement)) / name
    try:
        paths.write_private(path, raw)
    except FileExistsError:
        if path.read_bytes() != raw:
            raise RecordError(f"report {name} already exists with other bytes") from None
    return path


def write_loot(engagement: str, handle: str, raw: bytes) -> Path:
    """Keep one secret under its handle, sealed to the engagement's key and owner-only. One already kept stays as it is."""
    _readable("loot", handle, raw)
    with _sealing(engagement, loot_dir(engagement)) as seal:
        path = loot_path(engagement, seal.card.name_key, handle)
        try:
            paths.write_private(path, _seal(seal.card, LOOT, raw))
            seal.own(path)
        except FileExistsError:
            pass
    return path


def _check_digest(digest: str) -> None:
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise RecordError(f"raw reply name {digest!r} is not a SHA-256 in lower-case hexadecimal")


def keep_sealed(engagement: str, digest: str, data: bytes) -> Path:
    """Keep a raw reply sealed to the engagement's key, owner-only, under a name keyed from `digest`, the SHA-256 of `data`.

    The writer seals and never reads: only `Reader.sealed` opens it. One already kept stays as it is.
    """
    _check_digest(digest)
    if hashlib.sha256(data).hexdigest() != digest:
        raise RecordError(f"raw reply {digest} does not match its hash")
    folder = osint_dir(engagement) / "raw"
    with _sealing(engagement, folder) as seal:
        path = folder / evidence.name(seal.card.name_key, RAW, digest)
        try:
            paths.write_private(path, _seal(seal.card, RAW, data))
            seal.own(path)
        except FileExistsError:
            pass
    return path


# --- queued call documents --------------------------------------------------------

# The labels a payload key is derived under (_queue_key), from the writer card's name key: three, the key a call
# document waiting in queue.db is sealed under, the tool key a source's sealed API key is sealed under
# (`seal_tool_key`), and the notebook key a notebook note is sealed under (`seal_note`).
QUEUE_PAYLOAD = "queue-payload"
TOOL_KEY = "tool-key"
NOTEBOOK = "notebook"
KEY_LABELS = (QUEUE_PAYLOAD, TOOL_KEY, NOTEBOOK)
_QUEUE_NONCE, _QUEUE_TAG = 12, 16
# The kinds of the keyed names a queue row carries (evidence.name): its target alias and its dedup key.
ALIAS, DEDUP = "alias", "dedup"


def queue_card(engagement: str) -> keystore.WriterCard:
    """The writer card a queued call document of the engagement is sealed and opened with, read through
    keystore.writer_card, so it matches the `evidence_key` entry of the verified chain and nothing is unwrapped.
    Refused once the engagement is closed, as a writer's card is refused (`_card`). A chain that could not be read, its
    lock held past the wait or the chain not verifying, raises ChainUnread with that cause, since the engagement may
    well have its key; anything else raises RecordError."""
    try:
        if audit.marker_there(engagement):
            raise keystore.KeystoreError(_closed(engagement))
        return keystore.writer_card(engagement)
    except (keystore.KeystoreError, audit.AuditError) as exc:
        fault = _chain_fault(exc)
        if fault is not None:
            raise ChainUnread(f"the audit chain of {engagement!r} could not be read to match its writer card: {fault}",
                              fault) from exc
        raise RecordError(f"engagement {engagement!r} has no payload key here for its queued call documents: {exc}") from exc


def _queue_key(card: keystore.WriterCard, label: str) -> bytes:
    """The 32-byte key HKDF-SHA-256 derives from the card's name key for `label`, salted with the engagement. The name
    key itself never seals anything, and each label gives a key of its own."""
    if label not in KEY_LABELS:
        raise RecordError(f"{label!r} is not a payload key label")
    return HKDF(hashes.SHA256(), 32, salt=b"knight/" + card.engagement.encode("ascii"),
                info=b"knight/" + label.encode("ascii")).derive(card.name_key)


def _queue_aad(card: keystore.WriterCard, call_id: Any) -> bytes:
    """The associated data of one queued document: `knight/queue-payload`, the engagement and the call id, each ended
    by a zero byte, so a sealed document opens only as the call it was sealed for."""
    if not isinstance(call_id, str) or not CALL_ID.fullmatch(call_id):
        raise RecordError(f"call id {call_id!r} of engagement {card.engagement!r} is not 32 lowercase hexadecimal "
                          "characters")
    parts = ("knight/" + QUEUE_PAYLOAD, card.engagement, call_id)
    return b"".join(part.encode("ascii") + b"\x00" for part in parts)


def seal_payload(card: keystore.WriterCard, call_id: str, data: bytes) -> bytes:
    """The call document `data` sealed for queue.db: SEALED_PREFIX, a random 12-byte nonce, then AES-GCM under the
    engagement's payload key with the call's associated data."""
    aad = _queue_aad(card, call_id)
    nonce = secrets.token_bytes(_QUEUE_NONCE)
    return SEALED_PREFIX + nonce + AESGCM(_queue_key(card, QUEUE_PAYLOAD)).encrypt(nonce, data, aad)


def open_payload(card: keystore.WriterCard, call_id: str, blob: bytes) -> bytes:
    """The call document `seal_payload` sealed as `blob` for this call of the card's engagement. A blob without the
    prefix (a plaintext document among them), one too short to hold a nonce and a tag, and one whose tag fails are
    refused, naming the engagement and the call id and never a byte of the blob."""
    aad = _queue_aad(card, call_id)
    what = f"the queued call document of call {call_id} in engagement {card.engagement!r}"
    if not isinstance(blob, bytes) or not blob.startswith(SEALED_PREFIX):
        raise RecordError(f"{what} is not sealed; a document that is not sealed is never read")
    start = len(SEALED_PREFIX)
    if len(blob) < start + _QUEUE_NONCE + _QUEUE_TAG:
        raise RecordError(f"{what} is too short to be sealed")
    try:
        return AESGCM(_queue_key(card, QUEUE_PAYLOAD)).decrypt(blob[start:start + _QUEUE_NONCE],
                                                              blob[start + _QUEUE_NONCE:], aad)
    except InvalidTag:
        raise RecordError(f"{what} does not open under its payload key: it was changed, or sealed for another call "
                          "or engagement") from None


def queue_alias(card: keystore.WriterCard, key: str) -> str:
    """A queue row's target alias: the keyed name over the SHA-256 of `key`, the dispatcher's slot key for the call,
    so rows that share a slot share an alias and the target's text is not in queue.db."""
    return evidence.name(card.name_key, ALIAS, hashlib.sha256(key.encode("utf-8")).hexdigest())


def queue_dedup(card: keystore.WriterCard, identity: dict[str, Any]) -> str:
    """A queue row's dedup key: the keyed name over the SHA-256 of `identity` in canonical JSON (sorted keys, no
    spaces), as approval.canonical_bytes writes a signed document. The caller builds the identity."""
    if not isinstance(identity, dict):
        raise RecordError("a dedup identity is not a JSON object")
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return evidence.name(card.name_key, DEDUP, hashlib.sha256(canonical).hexdigest())


# --- sealed tool keys -------------------------------------------------------------

# A source's application programming interface (API) key, which a call's broker adds to the requests it forwards, is
# kept sealed in the engagement's `toolkeys/` folder, one file per source, `<source>.key`. The file holds the key id in
# clear, a line feed, then the sealed blob: TOOL_KEY_PREFIX, a random 12-byte nonce, and AES-GCM (Advanced Encryption
# Standard in Galois/Counter Mode) under the tool key HKDF derives from the writer card's name key under the label
# TOOL_KEY (`_queue_key`), with associated data that binds the engagement, the source and the key id. Whoever holds
# the writer card opens it, as a queued call document; nothing is unwrapped and nothing is sealed to the evidence
# public key. The key id is random (`secrets.token_hex(8)`), derived from nothing of the key, so the chain and every
# record can name it and the id reads without opening the key (`tool_key_id`). A refusal names the engagement, the
# source and the key id, and never a byte of a key or a blob.
TOOL_KEY_PREFIX = b"KNTK\x01"
# The bounds of a key, in bytes. A key shorter than TOOL_KEY_MIN is no real token, and TOOL_KEY_MAX bounds what a
# reader takes in.
TOOL_KEY_MIN, TOOL_KEY_MAX = 16, 4096
# Bytes inside 0x21 to 0x7E a key may not hold: a JSON encoder writes five of them escaped (Python's json the quote and
# the backslash, Go's encoding/json those and the angle brackets and the ampersand), an HTML encoder writes the quote,
# the ampersand, the angle brackets, the apostrophe and the plus sign as character references (Python's html.escape and
# Go's html/template), and an escaped copy of the key in a reply would pass the broker's scrub. The brackets are those
# of the scrub's marker, `[withheld]`, so no key can straddle a marker the scrub wrote and be made whole by it.
# sandbox/broker/serve.py KEY_REFUSED is this table again.
TOOL_KEY_REFUSED = b"\"&'+<>[\\]"
# A key id as write_tool_key makes it, and a source as the scope schema names one.
KEY_ID = re.compile(r"[0-9a-f]{16}")
SOURCE = re.compile(r"[a-z0-9_-]{1,64}")
TOOLKEYS = "toolkeys"
_KEY_ID_LEN = 16
# The longest file a sealed key can make: the clear id and its line feed, the prefix, the nonce, the largest key, the tag.
_TOOL_KEY_FILE_MAX = _KEY_ID_LEN + 1 + len(TOOL_KEY_PREFIX) + _QUEUE_NONCE + TOOL_KEY_MAX + _QUEUE_TAG


def check_key(key: bytes | bytearray) -> None:
    """Refuse a key that is empty, shorter than TOOL_KEY_MIN or longer than TOOL_KEY_MAX bytes, or that holds any byte
    outside printable ASCII 0x21 to 0x7E, so no space, carriage return, line feed or zero byte can reach a header, or any
    byte of TOOL_KEY_REFUSED, so a JSON or HTML encoder writes the key as it is and no key straddles the scrub's marker.
    The refusal names the rule and never a byte of the key."""
    if not isinstance(key, (bytes, bytearray)):
        raise RecordError("an API key is not bytes")
    if not key:
        raise RecordError("the API key is empty")
    if len(key) < TOOL_KEY_MIN:
        raise RecordError(f"the API key is shorter than {TOOL_KEY_MIN} bytes, too short for a real token")
    if len(key) > TOOL_KEY_MAX:
        raise RecordError(f"the API key is longer than {TOOL_KEY_MAX} bytes")
    if any(byte < 0x21 or byte > 0x7E for byte in key):
        raise RecordError("the API key holds a byte outside printable ASCII 0x21 to 0x7E: a space, a control character "
                          "or a byte past ASCII, which could break the header it is sent in")
    if any(byte in TOOL_KEY_REFUSED for byte in key):
        raise RecordError("the API key holds a quote, apostrophe, plus sign, backslash, angle bracket, square bracket or "
                          "ampersand, which a JSON or HTML encoder writes escaped or the scrub marker holds, so a reply "
                          "could carry the key past the scrub of the broker")


def check_password(secret: bytes | bytearray) -> None:
    """Refuse a test account's `<user name>:<password>` that is empty, longer than TOOL_KEY_MAX bytes or holds any byte
    outside printable ASCII 0x20 to 0x7E. It takes the characters check_key refuses, a space among them, and fewer bytes:
    those rules guard a key the broker scrubs from replies, and this secret goes to the sign-in tool alone, which writes it
    escaped in one body and prints no part of a reply. The refusal holds no byte of the secret."""
    if not isinstance(secret, (bytes, bytearray)):
        raise RecordError("the secret is not bytes")
    if not secret:
        raise RecordError("the secret is empty")
    if len(secret) > TOOL_KEY_MAX:
        raise RecordError(f"the secret is longer than {TOOL_KEY_MAX} bytes")
    if any(byte < 0x20 or byte > 0x7E for byte in secret):
        raise RecordError("the secret holds a byte outside printable ASCII 0x20 to 0x7E: a control character or a byte past "
                          "ASCII, which the sign-in tool does not send")


def _check_kept(source: str, key: bytes | bytearray) -> None:
    """The rule of what `source` keeps: check_password for a test account's (accountsource.PREFIX), check_key for a key."""
    (check_password if source.startswith(accountsource.PREFIX) else check_key)(key)


def toolkeys_dir(engagement: str) -> Path:
    """The folder that holds one engagement's sealed tool keys, which only the tool key functions here write and read."""
    return engagement_dir(engagement) / TOOLKEYS


def _tool_key_what(engagement: str, source: str) -> str:
    return f"the API key of source {source!r} in engagement {engagement!r}"


def _check_source(engagement: str, source: Any) -> str:
    if not isinstance(source, str) or not SOURCE.fullmatch(source):
        raise RecordError(f"source {source!r} of engagement {engagement!r} cannot name a tool key: it is not 1 to 64 "
                          "lower-case letters, digits, hyphens or underscores")
    return source


def _tool_aad(card: keystore.WriterCard, source: str, key_id: str) -> bytes:
    """The associated data of one sealed tool key: `knight/tool-key`, the engagement, the source and the key id, each
    ended by a zero byte, so a sealed key opens only as the source, engagement and key id it was sealed for."""
    _check_source(card.engagement, source)
    if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id):
        raise RecordError(f"key id {key_id!r} of source {source!r} in engagement {card.engagement!r} is not 16 "
                          "lower-case hexadecimal characters")
    parts = ("knight/" + TOOL_KEY, card.engagement, source, key_id)
    return b"".join(part.encode("ascii") + b"\x00" for part in parts)


def seal_tool_key(card: keystore.WriterCard, source: str, key_id: str, key: bytes | bytearray) -> bytes:
    """The API key `key` sealed for the source and key id: TOOL_KEY_PREFIX, a random 12-byte nonce, then AES-GCM under
    the engagement's tool key with the key's associated data. A key _check_kept refuses is refused here too."""
    aad = _tool_aad(card, source, key_id)
    try:
        _check_kept(source, key)
    except RecordError as exc:
        raise RecordError(f"{_tool_key_what(card.engagement, source)} is refused: {exc}") from None
    nonce = secrets.token_bytes(_QUEUE_NONCE)
    return TOOL_KEY_PREFIX + nonce + AESGCM(_queue_key(card, TOOL_KEY)).encrypt(nonce, key, aad)


def _tool_card(engagement: str, source: str) -> keystore.WriterCard:
    """The writer card a tool key is sealed and opened with, through queue_card, so a closed engagement is refused as a
    queued call document's is. A chain that could not be read stays ChainUnread, with its cause."""
    what = _tool_key_what(engagement, source)
    try:
        if audit.marker_there(engagement):
            raise RecordError(_closed(engagement))
        return queue_card(engagement)
    except ChainUnread as exc:
        raise ChainUnread(f"{what} cannot be sealed or opened: {exc}", exc.cause) from exc
    except RecordError as exc:
        raise RecordError(f"{what} cannot be sealed or opened: {exc}") from exc


def _tool_key_folder(engagement: str, make: bool) -> tuple[list[int], int | None]:
    """The open descriptors from $KNIGHT_HOME down to the engagement's toolkeys folder, each opened relative to the last
    with O_NOFOLLOW, and the last of them, or None when `make` is false and a folder is missing. With `make` each
    missing folder is made owner-only. The caller closes every descriptor."""
    folder = toolkeys_dir(engagement)
    fds: list[int] = []
    try:
        if make:
            fds.append(os.open(paths.private_dir(home()), os.O_RDONLY | os.O_DIRECTORY))
            # The engagement's own folder (folder.parent) is never made here: a seal makes its leaf alone (_leaf).
            for level in (folder.parent.parent, folder.parent, folder):
                fds.append(_open_folder(fds[-1], level.name, level, what="tool keys", make=level != folder.parent))
            return fds, fds[-1]
        fds.append(os.open(home(), os.O_RDONLY | os.O_DIRECTORY))
        for level in (folder.parent.parent, folder.parent, folder):
            fds.append(os.open(level.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        return fds, fds[-1]
    except FileNotFoundError:
        return fds, None
    except BaseException:
        for held in fds:
            os.close(held)
        raise


def _read_tool_key_file(engagement: str, source: str, limit: int) -> bytes | None:
    """At most `limit` bytes of the source's key file, or None when there is none. A symbolic link, anything but a
    regular file, or a folder on the way that is a link is refused."""
    name = f"{source}.key"
    what = _tool_key_what(engagement, source)
    try:
        fds, at = _tool_key_folder(engagement, make=False)
    except OSError as exc:
        raise RecordError(f"{what} cannot be read: a folder on the way to {toolkeys_dir(engagement)} is a symbolic "
                          f"link or cannot be opened ({exc.strerror})") from exc
    try:
        if at is None:
            return None
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RecordError(f"{what} at {toolkeys_dir(engagement) / name} is a symbolic link or cannot be read; "
                              "refused") from exc
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise RecordError(f"{what} at {toolkeys_dir(engagement) / name} is not a regular file; refused")
            return fh.read(limit)
    except OSError as exc:
        raise RecordError(f"{what} is a symbolic link or cannot be read: {exc.strerror}") from exc
    finally:
        for held in fds:
            os.close(held)


def _split_tool_key_file(engagement: str, source: str, raw: bytes) -> tuple[str, bytes]:
    """The clear key id and the sealed blob of a key file's bytes."""
    head = raw[:_KEY_ID_LEN]
    if raw[_KEY_ID_LEN:_KEY_ID_LEN + 1] != b"\n" or not KEY_ID.fullmatch(head.decode("ascii", "replace")):
        raise RecordError(f"{_tool_key_what(engagement, source)} is not a sealed tool key file: it does not start with "
                          "a key id and a line feed")
    return head.decode("ascii"), raw[_KEY_ID_LEN + 1:]


def tool_key_id(engagement: str, source: str) -> str | None:
    """The key id of the source's stored key, read from the clear head of its file without opening the key, or None
    when the engagement keeps no key for the source."""
    _check_source(engagement, source)
    raw = _read_tool_key_file(engagement, source, _KEY_ID_LEN + 1)
    if raw is None:
        return None
    return _split_tool_key_file(engagement, source, raw)[0]


def write_tool_key(engagement: str, source: str, key: bytes | bytearray) -> str:
    """Keep the source's API key sealed in the engagement's toolkeys folder, owner-only, under a new random key id,
    replacing an earlier key of the source; returns the key id.

    The key is checked (_check_kept) before anything is made, and the card is read through queue_card, so a closed
    engagement is refused. The file is written to a temporary name in the toolkeys folder, flushed, then moved onto
    `<source>.key` with os.replace, which takes the place of an earlier key in one step; the folder is flushed after.
    The temporary name is removed when any step fails. Every folder is opened relative to an open folder with
    O_NOFOLLOW, as write_plan opens them, so a symbolic link swapped in cannot redirect the write.
    """
    _check_source(engagement, source)
    what = _tool_key_what(engagement, source)
    try:
        _check_kept(source, key)
    except RecordError as exc:
        raise RecordError(f"{what} is refused: {exc}") from None
    with _sealing(engagement, None, lambda e: _tool_card(e, source)) as seal:
        card = seal.card
        key_id = secrets.token_hex(8)
        data = key_id.encode("ascii") + b"\n" + seal_tool_key(card, source, key_id, key)
        name = f"{source}.key"
        path = toolkeys_dir(engagement) / name
        had_folder = toolkeys_dir(engagement).is_dir()
        try:
            fds, at = _tool_key_folder(engagement, make=True)
        except OSError as exc:
            raise RecordError(_closed_refusal(engagement, f"cannot write {what} to {path}: {exc.strerror}")) from exc
        except RecordError as exc:
            raise RecordError(f"cannot write {what}: {exc}") from exc
        try:
            if at is None:
                raise RecordError(_closed_refusal(engagement, f"cannot write {what} to {path}: its folder could not be made"))
            if not had_folder:
                seal.made.append(toolkeys_dir(engagement))
            temp = f".{name}.{secrets.token_hex(8)}.part"
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    paths.flush(fh.fileno())
                os.replace(temp, name, src_dir_fd=at, dst_dir_fd=at)
                seal.own(path)
            except BaseException:
                try:
                    os.unlink(temp, dir_fd=at)
                except OSError:
                    pass
                raise
            paths.flush(at)
        except OSError as exc:
            raise RecordError(f"cannot write {what} to {path}: {exc.strerror}") from exc
        finally:
            for held in fds:
                os.close(held)
    return key_id


def open_tool_key(engagement: str, source: str) -> tuple[str, bytearray]:
    """The key id and the API key of the source, opened from its file under the engagement's tool key.

    Refused, each as one RecordError naming the engagement and the source: a closed engagement or a card not here; no
    key stored; a file that is a link or cannot be read; a file that does not start with a key id; a blob without the
    prefix (a plaintext key among them); one too short to hold a nonce and a tag; one whose tag fails, which is a key
    moved from another source or engagement, a changed key id, or a changed byte.
    """
    _check_source(engagement, source)
    what = _tool_key_what(engagement, source)
    card = _tool_card(engagement, source)
    raw = _read_tool_key_file(engagement, source, _TOOL_KEY_FILE_MAX + 1)
    if raw is None:
        raise RecordError(f"engagement {engagement!r} has no API key stored for source {source!r}")
    key_id, blob = _split_tool_key_file(engagement, source, raw)
    what = f"{what} under key id {key_id}"
    if not blob.startswith(TOOL_KEY_PREFIX):
        raise RecordError(f"{what} is not sealed; a key that is not sealed is never read")
    start = len(TOOL_KEY_PREFIX)
    if len(blob) < start + _QUEUE_NONCE + _QUEUE_TAG:
        raise RecordError(f"{what} is too short to be sealed")
    if len(raw) > _TOOL_KEY_FILE_MAX:
        raise RecordError(f"{what} is longer than any sealed key")
    try:
        key = bytearray(AESGCM(_queue_key(card, TOOL_KEY)).decrypt(blob[start:start + _QUEUE_NONCE],
                                                                   blob[start + _QUEUE_NONCE:],
                                                                   _tool_aad(card, source, key_id)))
    except InvalidTag:
        raise RecordError(f"{what} does not open under its tool key: it was changed, or sealed for another source, "
                          "engagement or key id") from None
    return key_id, key


def remove_tool_key(engagement: str, source: str) -> None:
    """Remove the source's key file and flush the folder. Refused when the engagement keeps no key for the source."""
    _check_source(engagement, source)
    what = _tool_key_what(engagement, source)
    try:
        fds, at = _tool_key_folder(engagement, make=False)
    except OSError as exc:
        raise RecordError(f"cannot remove {what}: a folder on the way to {toolkeys_dir(engagement)} is a symbolic link "
                          f"or cannot be opened ({exc.strerror})") from exc
    try:
        if at is None:
            raise RecordError(f"engagement {engagement!r} has no API key stored for source {source!r}")
        try:
            os.unlink(f"{source}.key", dir_fd=at)
        except FileNotFoundError:
            raise RecordError(f"engagement {engagement!r} has no API key stored for source {source!r}") from None
        paths.flush(at)
    except OSError as exc:
        raise RecordError(f"cannot remove {what}: {exc.strerror}") from exc
    finally:
        for held in fds:
            os.close(held)


# --- the notebook -----------------------------------------------------------------

# A PyRIT call given the notebook may end with a note its attacker model wrote for the next call on the same
# endpoint and objective. The last such note is kept in the engagement's `notebook/` folder, one slot per pair of
# endpoint id and objective id as the signed scope the call ran under gave them meaning (`note_key`): beside the two
# ids, the key holds the SHA-256 of the ai_endpoints entry the call resolved and of the objective's text, since an
# endpoint id is not unique across hosts and a scope signed again can point an id at another place or give an objective
# id new text, and either is another slot. The file is named by a hash of the key (`note_slot`), so neither id nor a
# target is in a name. The file holds NOTE_PREFIX, a random 12-byte nonce, and AES-GCM under the notebook key HKDF
# derives from the writer card's name key under the label NOTEBOOK (`_queue_key`), with associated data that binds the
# engagement, the slot and the two digests of its key. Whoever holds the writer card opens it, as a tool key, so the
# harness reads a slot back without the engagement's root. A note is checked before it is sealed and again once it is
# opened (`check_note`): the rule of containers/pyrit/run's own check (note_passes), the canary marker in its own shape or
# respelled (canary.carries) among it, and also not empty, since an empty note is no note to keep. No refusal quotes a
# byte of it.
NOTEBOOK_DIR = "notebook"
NOTE_PREFIX = b"KNNB\x01"
# The most characters a note holds, as the tool's own check counts them.
NOTE_MAX = 1024
# A slot as note_slot makes it.
NOTE_SLOT = re.compile(r"[0-9a-f]{64}")
_NOTE_SUFFIX = ".note"
# The longest file a sealed note can make: the prefix, the nonce, the largest note in UTF-8, the tag.
_NOTE_FILE_MAX = len(NOTE_PREFIX) + _QUEUE_NONCE + 4 * NOTE_MAX + _QUEUE_TAG


def check_note(note: bytes) -> str:
    """The note as text, or a RecordError naming the rule it breaks and never a byte of it: a note is UTF-8, not empty,
    at most NOTE_MAX characters, each printable or a line feed, with no brace in the text or in the text folded
    (canary.folded, so a fullwidth brace is a brace), and holds no canary marker, in its own shape or respelled
    (canary.carries: another case, its hex split by spaces or dashes, its prefix and hex on two lines, fullwidth and
    other compatibility forms, accented letters, digits of another script, its prefix alone, or 24 hex digits in a row
    with only spaces or punctuation between them). A note dropped for holding such a run for another reason errs on
    the safe side."""
    if not isinstance(note, (bytes, bytearray)):
        raise RecordError("a note is not bytes")
    if not note:
        raise RecordError("the note is empty")
    try:
        text = bytes(note).decode("utf-8")
    except UnicodeDecodeError:
        raise RecordError("the note is not UTF-8") from None
    if len(text) > NOTE_MAX:
        raise RecordError(f"the note is longer than {NOTE_MAX} characters")
    if any(c != "\n" and not c.isprintable() for c in text):
        raise RecordError("the note holds a character that is not printable and not a line feed")
    if any(brace in each for each in (text, canary.folded(text)) for brace in "{}"):
        raise RecordError("the note holds a brace, which a template could read")
    if canary.carries(text):
        raise RecordError("the note holds the canary marker, in its own shape or respelled")
    return text


def notebook_dir(engagement: str) -> Path:
    """The folder that holds one engagement's notebook slots, which only the notebook functions here write and read."""
    return engagement_dir(engagement) / NOTEBOOK_DIR


class NoteKey(NamedTuple):
    """The key of one notebook slot (note_key): the endpoint id and the objective id a call names, and the SHA-256 of
    the signed ai_endpoints entry and of the signed objective text those ids named for it."""

    endpoint: str
    objective: str
    entry_sha256: str
    text_sha256: str


def note_key(entry: Any, objective: Any, text: Any) -> NoteKey:
    """The key of the slot of a call to the signed ai_endpoints `entry` on the objective whose id is `objective` and
    whose signed text is `text`.

    The endpoint id is the entry's own. The entry's digest is the SHA-256 of the entry as canonical JSON (sorted keys,
    no spaces, UTF-8), so the same id signed again for another target, port, path, scheme, shape, provider or account
    is another slot; the text's is the SHA-256 of its UTF-8, so the same objective id with new text is another slot.
    An entry that is no object, an id or an objective id that is no string or empty, a text that is no string or
    empty, or an entry JSON cannot write is refused."""
    if not isinstance(entry, dict):
        raise RecordError("a notebook slot needs the signed endpoint entry as an object")
    for what, value in (("an endpoint id", entry.get("id")), ("an objective id", objective), ("an objective text", text)):
        if not isinstance(value, str) or not value:
            raise RecordError(f"a notebook slot needs {what} that is a string, not empty")
    try:
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise RecordError("a notebook slot needs a signed endpoint entry JSON can write") from None
    return NoteKey(entry["id"], objective, hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
                   hashlib.sha256(text.encode("utf-8")).hexdigest())


def note_slot(key: NoteKey) -> str:
    """The slot of a key: the SHA-256 of `knight/notebook`, a zero byte, and the key's two ids and two digests as a
    JSON array, so the ids are kept apart and a name of fixed length holds neither, nor anything the entry holds."""
    if not isinstance(key, tuple) or len(key) != 4:
        raise RecordError("a notebook slot needs a key of two ids and two digests")
    for what, value in (("an endpoint", key[0]), ("an objective", key[1])):
        if not isinstance(value, str) or not value:
            raise RecordError(f"a notebook slot needs {what} id that is a string, not empty")
    for what, value in (("endpoint entry", key[2]), ("objective text", key[3])):
        if not isinstance(value, str) or not SHA256.fullmatch(value):
            raise RecordError(f"a notebook slot needs the {what}'s SHA-256 in lower-case hexadecimal")
    bound = json.dumps(list(key), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(b"knight/" + NOTEBOOK.encode("ascii") + b"\x00" + bound).hexdigest()


def _note_what(engagement: str, slot: str) -> str:
    return f"notebook slot {slot} of engagement {engagement!r}"


def _note_aad(card: keystore.WriterCard, key: NoteKey) -> bytes:
    """The associated data of one sealed note: `knight/notebook`, the engagement, the key's slot, and the key's digests
    of the endpoint entry and of the objective text, each ended by a zero byte, so a sealed note opens only as the slot
    and engagement it was sealed for, under the entry and text it was sealed under."""
    slot = note_slot(key)
    parts = ("knight/" + NOTEBOOK, card.engagement, slot, key[2], key[3])
    return b"".join(part.encode("ascii") + b"\x00" for part in parts)


def seal_note(card: keystore.WriterCard, key: NoteKey, note: bytes) -> bytes:
    """The note sealed for the key's slot: NOTE_PREFIX, a random 12-byte nonce, then AES-GCM under the engagement's
    notebook key with the key's associated data. A note check_note refuses is refused here too."""
    aad = _note_aad(card, key)
    try:
        check_note(note)
    except RecordError as exc:
        raise RecordError(f"{_note_what(card.engagement, note_slot(key))} is refused: {exc}") from None
    nonce = secrets.token_bytes(_QUEUE_NONCE)
    return NOTE_PREFIX + nonce + AESGCM(_queue_key(card, NOTEBOOK)).encrypt(nonce, bytes(note), aad)


def _note_card(engagement: str) -> keystore.WriterCard:
    """The writer card a note is sealed and opened with, through queue_card, so a closed engagement is refused as a
    tool key's is. A chain that could not be read stays ChainUnread, with its cause."""
    what = f"the notebook of engagement {engagement!r}"
    try:
        if audit.marker_there(engagement):
            raise RecordError(_closed(engagement))
        return queue_card(engagement)
    except ChainUnread as exc:
        raise ChainUnread(f"{what} cannot be sealed or opened: {exc}", exc.cause) from exc
    except RecordError as exc:
        raise RecordError(f"{what} cannot be sealed or opened: {exc}") from exc


def _notebook_folder(engagement: str, make: bool) -> tuple[list[int], int | None]:
    """The open descriptors from $KNIGHT_HOME down to the engagement's notebook folder, as _tool_key_folder opens the
    toolkeys folder, and the last of them, or None when `make` is false and a folder is missing. The caller closes
    every descriptor."""
    folder = notebook_dir(engagement)
    fds: list[int] = []
    try:
        if make:
            fds.append(os.open(paths.private_dir(home()), os.O_RDONLY | os.O_DIRECTORY))
            # The engagement's own folder (folder.parent) is never made here: a seal makes its leaf alone (_leaf).
            for level in (folder.parent.parent, folder.parent, folder):
                fds.append(_open_folder(fds[-1], level.name, level, what="notes", make=level != folder.parent))
            return fds, fds[-1]
        fds.append(os.open(home(), os.O_RDONLY | os.O_DIRECTORY))
        for level in (folder.parent.parent, folder.parent, folder):
            fds.append(os.open(level.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        return fds, fds[-1]
    except FileNotFoundError:
        return fds, None
    except BaseException:
        for held in fds:
            os.close(held)
        raise


def _read_at(at: int, name: str, limit: int, what: str) -> bytes | None:
    """At most `limit` bytes of the file `name` in the open folder `at`, or None when there is none. A symbolic link or
    anything but a regular file is refused; an OSError of the read itself is the caller's to word."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=at)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RecordError(f"{what} is a symbolic link or cannot be read; refused") from exc
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise RecordError(f"{what} is not a regular file; refused")
        return fh.read(limit)


def _read_note_file(engagement: str, slot: str, limit: int) -> bytes | None:
    """At most `limit` bytes of the slot's file, or None when there is none. A symbolic link, anything but a regular
    file, or a folder on the way that is a link is refused."""
    name = slot + _NOTE_SUFFIX
    what = _note_what(engagement, slot)
    try:
        fds, at = _notebook_folder(engagement, make=False)
    except OSError as exc:
        raise RecordError(f"{what} cannot be read: a folder on the way to {notebook_dir(engagement)} is a symbolic "
                          f"link or cannot be opened ({exc.strerror})") from exc
    try:
        if at is None:
            return None
        return _read_at(at, name, limit, what)
    except OSError as exc:
        raise RecordError(f"{what} is a symbolic link or cannot be read: {exc.strerror}") from exc
    finally:
        for held in fds:
            os.close(held)


def write_note(engagement: str, key: NoteKey, note: bytes) -> str:
    """Keep `note` sealed in the slot of the key (note_key), owner-only, replacing the slot's earlier note; returns the
    SHA-256 of the note. It is stage_note then place_note, so the slot takes the note in one step or keeps what it held.
    """
    place_note(engagement, key, stage_note(engagement, key, note))
    return hashlib.sha256(bytes(note)).hexdigest()


def stage_note(engagement: str, key: NoteKey, note: bytes) -> str:
    """Seal `note` for the slot of the key (note_key) to a staging name in the notebook folder, owner-only and flushed,
    and return that name, `.<slot>.note.<16 hex digits>.part`, for place_note to put on the slot or discard_note to
    remove. The slot itself is not touched.

    The note is checked (check_note) before anything is made, and the card is read through queue_card, so a closed
    engagement is refused, as is a chain that could not be read (ChainUnread). The staging name is removed when any step
    fails, and the folder is flushed once it holds it. Every folder is opened relative to an open folder with O_NOFOLLOW,
    as write_tool_key opens them, so a folder on the way that is a link is refused.
    """
    slot = note_slot(key)
    what = _note_what(engagement, slot)
    try:
        check_note(note)
    except RecordError as exc:
        raise RecordError(f"{what} is refused: {exc}") from None
    with _sealing(engagement, None, _note_card) as seal:
        data = seal_note(seal.card, key, note)
        had_folder = notebook_dir(engagement).is_dir()
        try:
            fds, at = _notebook_folder(engagement, make=True)
        except OSError as exc:
            raise RecordError(_closed_refusal(engagement, f"cannot write {what}: {exc.strerror}")) from exc
        except RecordError as exc:
            raise RecordError(f"cannot write {what}: {exc}") from exc
        try:
            if at is None:
                raise RecordError(_closed_refusal(engagement, f"cannot write {what}: its folder could not be made"))
            if not had_folder:
                seal.made.append(notebook_dir(engagement))
            temp = f".{slot}{_NOTE_SUFFIX}.{secrets.token_hex(8)}.part"
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    paths.flush(fh.fileno())
                # A private name: taken back if the engagement turns out closed once the seal is done (_sealing).
                seal.own(notebook_dir(engagement) / temp, private=True)
                paths.flush(at)
            except BaseException:
                try:
                    os.unlink(temp, dir_fd=at)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise RecordError(f"cannot write {what}: {exc.strerror}") from exc
        finally:
            for held in fds:
                os.close(held)
    return temp


def _staged_of(engagement: str, key: NoteKey | None, staged: Any) -> str:
    """`staged` when it is a staging name stage_note gives (of the key's slot, for a key), else a RecordError."""
    slot = note_slot(key) if key is not None else None
    if not (isinstance(staged, str) and _NOTE_TEMP.fullmatch(staged) and (slot is None or staged.startswith(f".{slot}{_NOTE_SUFFIX}."))):
        what = _note_what(engagement, slot) if slot is not None else f"the notebook of engagement {engagement!r}"
        raise RecordError(f"{staged!r} is not a staged note of {what}")
    return staged


def place_note(engagement: str, key: NoteKey, staged: str) -> None:
    """Put the note stage_note sealed to `staged` on the slot of the key, with one os.replace in the notebook folder,
    which takes the place of the earlier note in one step, and flush the folder. A name that is not a staging name of
    that slot is refused. When the move fails, or the engagement is closed, the staging name is removed and the slot
    holds what it held; a RecordError says so."""
    slot = note_slot(key)
    what = _note_what(engagement, slot)
    _staged_of(engagement, key, staged)
    try:
        fds, at = _notebook_folder(engagement, make=False)
    except OSError as exc:
        raise RecordError(f"cannot write {what}: a folder on the way to {notebook_dir(engagement)} is a symbolic link "
                          f"or cannot be opened ({exc.strerror})") from exc
    try:
        if at is None:
            raise RecordError(_closed_refusal(engagement, f"cannot write {what}: its folder is gone"))
        try:
            if audit.marker_there(engagement):
                raise RecordError(_closed_refusal(engagement, "it is closed"))
            there = os.stat(staged, dir_fd=at, follow_symlinks=False)
            os.replace(staged, slot + _NOTE_SUFFIX, src_dir_fd=at, dst_dir_fd=at)
        except BaseException:
            try:
                os.unlink(staged, dir_fd=at)
            except OSError:
                pass
            raise
        paths.flush(at)
        if audit.marker_there(engagement):
            # A close that ran meanwhile may have removed the slots before this move: the note is taken back, as a
            # seal takes back what it created (_take_back), unless the name holds another file by now.
            now = os.stat(slot + _NOTE_SUFFIX, dir_fd=at, follow_symlinks=False)
            if (now.st_dev, now.st_ino) == (there.st_dev, there.st_ino):
                os.unlink(slot + _NOTE_SUFFIX, dir_fd=at)
                paths.flush(at)
            raise RecordError(_closed_refusal(engagement, "it is closed"))
    except OSError as exc:
        raise RecordError(f"cannot write {what}: {exc.strerror}") from exc
    finally:
        for held in fds:
            os.close(held)


def discard_note(engagement: str, staged: str) -> None:
    """Remove a staging name stage_note gave, when its note is not to be put on its slot; one already gone is no error."""
    _remove_in_notebook(engagement, lambda at: [_staged_of(engagement, None, staged)], f"the notebook of engagement {engagement!r}")


def take_note(engagement: str, key: NoteKey) -> bytes | None:
    """Take the note in the slot of the key (note_key): the slot is renamed, in one os.rename in the notebook folder, to
    a name of this take's own (`.<slot>.note.<16 hex digits>.taken`), then that file is opened under the engagement's
    notebook key and unlinked, so the slot is empty from the rename on. Returns the note, or None when the slot was
    empty, which is also what a take that lost the rename to another gets: one taker wins, and a note sealed after the
    rename is a fresh slot no taker removes.

    The rename needs no card. Once it is done, a taken file that does not open (a chain that could not be read to match
    the card, ChainUnread, or any refusal open_note words) is lost on the safe side: it is unlinked whatever happens and
    the RecordError raised. A rename that fails another way (a folder on the way that is a link, an I/O error) leaves
    the slot as it was and raises a RecordError; such a folder refuses every seal too (stage_note)."""
    slot = note_slot(key)
    what = _note_what(engagement, slot)
    try:
        fds, at = _notebook_folder(engagement, make=False)
    except OSError as exc:
        raise RecordError(f"{what} cannot be taken: a folder on the way to {notebook_dir(engagement)} is a symbolic link "
                          f"or cannot be opened ({exc.strerror})") from exc
    try:
        if at is None:
            return None
        taken = f".{slot}{_NOTE_SUFFIX}.{secrets.token_hex(8)}.taken"
        try:
            os.rename(slot + _NOTE_SUFFIX, taken, src_dir_fd=at, dst_dir_fd=at)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise RecordError(f"{what} cannot be taken: {exc.strerror}") from exc
        try:
            card = _note_card(engagement)
            try:
                blob = _read_at(at, taken, _NOTE_FILE_MAX + 1, what)
            except OSError as exc:
                raise RecordError(f"{what} is a symbolic link or cannot be read: {exc.strerror}") from exc
            return None if blob is None else _opened(card, key, what, blob)
        finally:
            try:
                os.unlink(taken, dir_fd=at)
                paths.flush(at)
            except OSError:
                pass
    finally:
        for held in fds:
            os.close(held)


def open_note(engagement: str, key: NoteKey) -> bytes | None:
    """The note in the slot of the key (note_key), opened under the engagement's notebook key, or None when the slot is
    empty. A key whose entry or text differs from the one a note was written under names another slot, so that note is
    never opened for it.

    Refused, each as one RecordError naming the engagement and the slot and never a byte of the note: a closed
    engagement or a card not here; a file that is a link or cannot be read; a blob without the prefix (a plaintext note
    among them); one too short to hold a nonce and a tag, or longer than any sealed note; one whose tag fails, which is a
    note moved from another slot or engagement or a changed byte; and a note check_note refuses.
    """
    slot = note_slot(key)
    what = _note_what(engagement, slot)
    card = _note_card(engagement)
    blob = _read_note_file(engagement, slot, _NOTE_FILE_MAX + 1)
    if blob is None:
        return None
    return _opened(card, key, what, blob)


def _opened(card: keystore.WriterCard, key: NoteKey, what: str, blob: bytes) -> bytes:
    """The note a sealed slot file's `blob` holds, opened under the notebook key, or a RecordError (open_note)."""
    if not blob.startswith(NOTE_PREFIX):
        raise RecordError(f"{what} is not sealed; a note that is not sealed is never read")
    start = len(NOTE_PREFIX)
    if len(blob) < start + _QUEUE_NONCE + _QUEUE_TAG:
        raise RecordError(f"{what} is too short to be sealed")
    if len(blob) > _NOTE_FILE_MAX:
        raise RecordError(f"{what} is longer than any sealed note")
    try:
        note = AESGCM(_queue_key(card, NOTEBOOK)).decrypt(blob[start:start + _QUEUE_NONCE], blob[start + _QUEUE_NONCE:],
                                                          _note_aad(card, key))
    except InvalidTag:
        raise RecordError(f"{what} does not open under its notebook key: it was changed, or sealed for another slot or "
                          "engagement") from None
    try:
        check_note(note)
    except RecordError as exc:
        raise RecordError(f"{what} is refused: {exc}") from None
    return note


def _remove_in_notebook(engagement: str, names: Callable[[int], list[str]], what: str) -> list[str]:
    """Unlink each name `names` gives for the open notebook folder, flush the folder, and return the names that were
    there. A missing folder or name is nothing to remove."""
    try:
        fds, at = _notebook_folder(engagement, make=False)
    except OSError as exc:
        raise RecordError(f"cannot remove {what}: a folder on the way to {notebook_dir(engagement)} is a symbolic link "
                          f"or cannot be opened ({exc.strerror})") from exc
    try:
        if at is None:
            return []
        removed = []
        for name in names(at):
            try:
                os.unlink(name, dir_fd=at)
            except FileNotFoundError:
                continue
            removed.append(name)
        if removed:
            paths.flush(at)
        return removed
    except OSError as exc:
        raise RecordError(f"cannot remove {what}: {exc.strerror}") from exc
    finally:
        for held in fds:
            os.close(held)


def remove_note(engagement: str, key: NoteKey) -> bool:
    """Remove the slot of the key (note_key) and flush the folder; whether there was a note to remove. An empty slot is
    no error. A slot written under an entry or a text the scope no longer signs for the ids is another slot, which this
    does not reach while the scope signs another; it is opened again only under the same entry and text, and close
    removes it (remove_notes)."""
    slot = note_slot(key)
    return bool(_remove_in_notebook(engagement, lambda at: [slot + _NOTE_SUFFIX], _note_what(engagement, slot)))


_NOTE_FILE = re.compile(NOTE_SLOT.pattern + re.escape(_NOTE_SUFFIX))
_NOTE_TEMP = re.compile(r"\." + NOTE_SLOT.pattern + re.escape(_NOTE_SUFFIX) + r"\.[0-9a-f]{16}\.part")
_NOTE_TAKEN = re.compile(r"\." + NOTE_SLOT.pattern + re.escape(_NOTE_SUFFIX) + r"\.[0-9a-f]{16}\.taken")


def remove_notes(engagement: str) -> int:
    """Remove every slot of the engagement's notebook, and any staging name (stage_note) or taken name (take_note) a
    crash or a failed step left, and flush the folder; how many slots were removed, which counts neither of those.
    Nothing else in the folder is touched."""

    def names(at: int) -> list[str]:
        return [n for n in sorted(os.listdir(at)) if _NOTE_FILE.fullmatch(n) or _NOTE_TEMP.fullmatch(n) or _NOTE_TAKEN.fullmatch(n)]

    removed = _remove_in_notebook(engagement, names, f"the notebook of engagement {engagement!r}")
    return sum(1 for name in removed if _NOTE_FILE.fullmatch(name))


# --- plans --------------------------------------------------------------------------


def plan_bytes(doc: dict[str, Any]) -> bytes:
    """The plaintext a plan file seals: the plan document as indented JSON with sorted keys and a final newline.

    decision.record_plan records its SHA-256 in the chain's `plan` entry, and read_plan opens the file only to it.
    """
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def _plan_name(doc: dict[str, Any]) -> str:
    """`<plan hash>-<recorded inputs hash, 16 characters>.plan`.

    The same plan can rest on recorded inputs that differ outside its hash (a new signature over the same scope, a
    chain head moved by a refused call), so the name carries both hashes. The second is plan._hash over `recorded`.
    """
    sha = doc.get("sha256")
    if not isinstance(sha, str) or not SHA256.fullmatch(sha):
        raise RecordError(f"plan hash {sha!r} is not a SHA-256 in lower-case hexadecimal")
    inputs = hashlib.sha256(json.dumps(doc["recorded"], sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return f"{sha}-{inputs[:16]}.plan"


def _open_folder(parent_fd: int, name: str, where: Path, what: str = "plans", make: bool = True) -> int:
    """Open an owner-only folder under parent_fd, never through a symbolic link, creating it if missing when `make`.

    An engagement's own folder is opened with `make` false, since a seal never makes it (`_leaf`): one that is missing
    raises FileNotFoundError, which the caller refuses in the closed words when the engagement is closed."""
    if make:
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent_fd)
    except FileNotFoundError:
        if make:
            raise RecordError(f"cannot open {where}: it was removed while it was opened") from None
        raise
    except OSError as exc:
        if os.path.islink(where):
            raise RecordError(f"{where} is a symbolic link; {what} are written only to a real folder") from exc
        raise RecordError(f"cannot open {where}: {exc}") from exc
    if os.fstat(fd).st_mode & 0o077:
        os.close(fd)
        raise RecordError(f"{where} can be read or written by other users; make it owner-only (chmod 700)")
    return fd


def _plan_hashes(entries: list[dict[str, Any]], name: str) -> list[str]:
    """The plaintext SHA-256 each `plan` entry of a verified chain holds for the plan file `name`, each once, in order."""
    hashes: list[str] = []
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == PLAN and isinstance(data, dict) and data.get("file") == name:
            sha = data.get("file_sha256")
            if isinstance(sha, str) and SHA256.fullmatch(sha) and sha not in hashes:
                hashes.append(sha)
    return hashes


def _plan_kept(folder_fd: int, name: str, path: Path, engagement: str, data: bytes, blob: bytes) -> Path:
    """`path`, when the file already at the plan's name is this plan, judged without unwrapping any key.

    A symbolic link or anything but a regular file there is refused first. The verified chain's `plan` entries that
    name the file hold the SHA-256 of the plaintext sealed there. When none names it, the file was left by a write cut
    short, was never recorded, or another plan run is recording it now; without the key nothing tells these apart, so
    it is refused with the path to remove. When entries name it with other hashes only, it is another plan. When one
    holds this plan's hash, the file there must still look like this plan's seal, the same clear header and the same
    length as `blob` (a seal's length follows from its plaintext's), so a file emptied, cut short or replaced with
    plaintext is refused too. Nothing is written either way.
    """
    mode = os.stat(name, dir_fd=folder_fd, follow_symlinks=False).st_mode
    if stat.S_ISLNK(mode):
        raise RecordError(f"{path} is a symbolic link; refused")
    if not stat.S_ISREG(mode):
        raise RecordError(f"{path} is not a regular file; refused")
    hashes = _plan_hashes(chain(engagement), name)
    if not hashes:
        raise RecordError(f"{path} exists, and no plan entry in {engagement}'s chain names it: it was left by a write "
                          "cut short, was never recorded, or is being recorded by another plan run; if no other knight "
                          f"plan is running, remove {path} and plan again")
    other = RecordError(f"{path} exists and holds something other than this plan")
    if hashlib.sha256(data).hexdigest() not in hashes:
        raise other
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_fd)
    except OSError as exc:
        raise RecordError(f"{path} is a symbolic link or cannot be read; refused") from exc
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise RecordError(f"{path} is not a regular file; refused")
        there = fh.read(len(blob) + 1)
    try:
        same = len(there) == len(blob) and evidence._read_header(there) == evidence._read_header(blob)
    except evidence.EvidenceError:
        same = False
    if not same:
        raise other
    return path


def plan_key(engagement: str, scope: dict[str, Any]) -> list[dict[str, Any]]:
    """Make sure `engagement` has an evidence key, or make it, before a plan builds its graph from the chain or asks the advisor.

    `scope` is the plan's verified scope, after the halt was read; keystore.ensure reads it for the engagement it
    names and its authorization mode, and makes a key only under file custody, so a letter mode scope is refused
    there. Under passphrase custody an engagement with no key and no engagement_closed entry is refused here with a
    line that names planning, so the plan spends no advisor call and writes nothing to the chain; `write_plan` then only
    seals with the card. A closed engagement stays halted, so its plan is refused before it gets here; a chain with an
    engagement_closed entry and no key that reaches here anyway gets keystore.ensure's own refusal. A chain that does
    not verify is refused as the graph would refuse it. It returns the verified chain it read, before any
    key entry it made, so the plan refuses claimed work from that same read.
    """
    try:
        entries = audit.entries(engagement)
    except audit.LockTimeout as exc:
        raise RecordError(f"audit chain for {engagement!r} cannot be read: {exc}") from exc
    except audit.AuditError as exc:
        raise RecordError(f"audit chain for {engagement!r} is broken: {exc}") from exc
    try:
        kinds = {entry.get("kind") for entry in entries}
        if (keystore.scope_refusal(engagement, scope) is None and not unmigrated(entries, engagement)
                and not kinds & {keystore.KEY, keystore.CLOSED}):
            kind = keystore.configured().kind
            if kind != keystore.FileCustody.kind:
                raise RecordError(f"engagement {engagement} has no evidence key, and {kind} custody makes one only with "
                                  f"the operator there, never while planning; make it first with: "
                                  f"{migrate_command(engagement)}")
        keystore.ensure(engagement, scope=scope)
    except (keystore.KeystoreError, audit.AuditError) as exc:
        raise RecordError(f"nothing can be sealed for engagement {engagement!r}: {exc}") from exc
    return entries


def write_plan(doc: dict[str, Any]) -> tuple[Path, tuple[int, int] | None]:
    """Keep the plan sealed to its engagement's key under its hashes. The same plan is stored once; a different file at
    that path is refused. It returns the path, and the device and inode of the file this call linked there, or None
    when the plan was there already, so `remove_plan` can take back only this call's file when its record is refused.

    It seals with the writer card and never unwraps a key; the key was made, or found, before the plan was
    (`plan_key`), and an engagement with none here is refused. The plan is sealed in memory first, then
    written to a temporary name in the plans folder, flushed, and linked to the plan's name, which a link never
    replaces; the temporary name is removed whatever happens, so a write cut short leaves nothing at the plan's name.
    The folder is flushed through the descriptor held for it, and when that fails the name this call linked is removed
    too. Every folder and the file are opened relative to an open folder with O_NOFOLLOW, so a symbolic link swapped in
    between a check and the write cannot redirect it. A file already at the plan's name is judged by the chain
    (`_plan_kept`), never opened.
    """
    engagement = doc["engagement"]
    folder = plans_dir(engagement)
    name = _plan_name(doc)
    path = folder / name
    data = plan_bytes(doc)
    with _sealing(engagement, None) as seal:
        try:
            blob = _seal(seal.card, PLAN, data)
        except evidence.EvidenceError as exc:
            raise RecordError(f"cannot seal {path}: {exc}") from exc
        root = paths.private_dir(home())
        fds: list[int] = []
        try:
            fds.append(os.open(root, os.O_RDONLY | os.O_DIRECTORY))
            # The engagement's own folder (folder.parent) is never made here: a seal makes its leaf alone (_leaf).
            had_folder = folder.is_dir()
            for level in (folder.parent.parent, folder.parent, folder):
                try:
                    fds.append(_open_folder(fds[-1], level.name, level, make=level != folder.parent))
                except FileNotFoundError:
                    raise RecordError(_closed_refusal(engagement, f"its folder {folder.parent} is missing")) from None
            if not had_folder:
                seal.made.append(folder)
            at = fds[-1]
            try:
                os.stat(name, dir_fd=at, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                return _plan_kept(at, name, path, engagement, data, blob), None
            # A name no plan file takes: a dot first, and no .plan suffix.
            temp = f".{name.removesuffix('.plan')}.{secrets.token_hex(8)}.part"
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=at)
            try:
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(blob)
                        fh.flush()
                        paths.flush(fh.fileno())
                        made = os.fstat(fh.fileno())
                    os.link(temp, name, src_dir_fd=at, dst_dir_fd=at, follow_symlinks=False)
                    seal.own(path)
                finally:
                    try:
                        os.unlink(temp, dir_fd=at)
                    except OSError:
                        pass
            except FileExistsError:
                # Another plan run linked the same name between the check above and this link.
                return _plan_kept(at, name, path, engagement, data, blob), None
            try:
                paths.flush(at)
            except BaseException:
                # The name is this call's own link, so a folder flush that fails takes it back and leaves nothing there.
                try:
                    there = os.stat(name, dir_fd=at, follow_symlinks=False)
                    if (there.st_dev, there.st_ino) == (made.st_dev, made.st_ino):
                        os.unlink(name, dir_fd=at)
                except OSError:
                    pass
                raise
        except OSError as exc:
            raise RecordError(f"cannot write {path}: {exc}") from exc
        finally:
            for fd in fds:
                os.close(fd)
    return path, (made.st_dev, made.st_ino)


def remove_plan(engagement: str, name: str, made: tuple[int, int]) -> bool:
    """Remove the plan file `write_plan` linked at `name` in this process, once its record was refused, so the next plan
    is judged afresh and not by a file no entry names. True when it was removed.

    Only that file goes: the name must still hold the device and inode `write_plan` returned, and no verified `plan`
    entry may name it, since the same plan recorded by another run keeps its file. The folders are opened as
    `write_plan` opens them, never through a symbolic link, and none is made. Anything else, a chain that cannot be
    read included, leaves the file where it is.
    """
    folder = plans_dir(engagement)
    fds: list[int] = []
    try:
        fds.append(os.open(home(), os.O_RDONLY | os.O_DIRECTORY))
        for level in (folder.parent.parent, folder.parent, folder):
            fds.append(os.open(level.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fds[-1]))
        at = fds[-1]
        there = os.stat(name, dir_fd=at, follow_symlinks=False)
        if (there.st_dev, there.st_ino) != made or _plan_hashes(chain(engagement), name):
            return False
        os.unlink(name, dir_fd=at)
        try:
            paths.flush(at)
        except OSError:
            pass
    except (OSError, RecordError):
        return False
    finally:
        for fd in fds:
            os.close(fd)
    return True


def _plan_closed(engagement: str, entries: list[dict[str, Any]] | None = None) -> bool:
    try:
        return audit.marker_there(engagement) or (entries is not None and audit.closed_entry(entries) is not None)
    except audit.AuditError:
        return False


def read_plan(path: str | Path) -> Any:
    """The plan document in the sealed plan file at `path`, opened only through the verified chain's `plan` entry that
    names its file, and checked against the SHA-256 of the plaintext that entry holds.

    The header names the engagement, so a copy opens anywhere under its own name; an edited header, a changed byte, a
    renamed file, or another plan of the engagement under this one's name opens nothing. No key is unwrapped for a file
    whose name no verified plan entry of the header's engagement names; a file that borrows a recorded name unwraps
    that engagement's key and is then refused. A plaintext plan is refused: plans are read only sealed.

    Each refusal is one RecordError line, in this order: the file cannot be read or is not a regular file; a plaintext
    plan; not a sealed plan (the header cannot be read, or its engagement cannot name a folder; the header parser
    refuses an unsafe id first); a closed engagement (its closed marker, judged before the chain is read, or an
    `engagement_closed` entry in it); a chain that is missing or broken; no verified `plan` entry names the file; an
    engagement whose records still wait for `knight evidence migrate`, which the reader refuses with that command; the
    key is not available here; the file does not open to the hash the entry holds; the plaintext is not valid JSON.
    """
    path = Path(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        try:
            # Before fdopen, which refuses a folder with its own error.
            regular = stat.S_ISREG(os.fstat(fd).st_mode)
        except OSError:
            os.close(fd)
            raise
        if not regular:
            os.close(fd)
            raise RecordError(f"cannot read plan {path}: it is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            blob = fh.read()
    except OSError as exc:
        raise RecordError(f"cannot read plan {path}: {exc}") from exc
    if blob.lstrip().startswith(b"{"):
        raise RecordError(f"{path} is a plaintext plan; plans are read only sealed")
    try:
        _, header, _ = evidence._read_header(blob)
    except evidence.EvidenceError as exc:
        raise RecordError(f"{path} is not a sealed plan: {exc}") from exc
    engagement = header.engagement
    # _read_header refuses such a header first, since evidence.Header checks the id; this stays as defence in depth,
    # so a name that cannot be a folder never reaches the chain or the key if that check ever loosens.
    if not paths.safe_id(engagement):
        raise RecordError(f"{path} is not a sealed plan: its header names engagement {engagement!r}, which cannot name a folder")
    closed = f"engagement {engagement} is closed; its plans cannot be read"
    if _plan_closed(engagement):
        raise RecordError(closed)
    entries = chain(engagement)
    if _plan_closed(engagement, entries):
        raise RecordError(closed)
    # Before any key: the header is clear text, so a file whose name no verified entry of the claimed engagement names
    # never gets that engagement's key unwrapped. A file that borrows a recorded name does, and is refused when its
    # bytes do not open to the hash the entry holds.
    hashes = _plan_hashes(entries, path.name)
    if not hashes:
        raise RecordError(f"{path} does not open: no plan entry in {engagement}'s chain names this file; it was never "
                          "recorded, or was renamed")
    reader = open(engagement)
    prefix = f"the evidence key for {engagement} is unavailable"
    try:
        reader._keys()
    except RecordError as exc:
        message = str(exc)
        if not message.startswith(prefix):
            raise
        try:
            kind = keystore.custody_of(entries).kind
        except keystore.KeystoreError:
            kind = "unknown custody"
        reason = message.removeprefix(prefix).removeprefix(":").strip()
        raise RecordError(f"the plan for {engagement} is sealed and its key is not available here ({kind}): {reason}") from exc
    raw: bytes | None = None
    for sha in hashes:
        try:
            raw = reader._open(blob, PLAN, sha)
            break
        except evidence.EvidenceError:
            continue
    if raw is None:
        raise RecordError(f"{path} does not open: it was changed, or is not the plan the chain names")
    try:
        return _loads(raw)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise RecordError(f"cannot read plan {path}: {exc}") from exc


def canonical_target(target: str) -> str:
    """The gate's spelling of a target: lower case, one trailing dot removed, IP addresses canonical.

    Names must be ASCII, since Python and the gate lower-case some non-ASCII
    letters differently. An IPv4-mapped IPv6 address reads as its IPv4
    address, and an IPv6 zone is refused, as free text. The rule lives in
    naming.canonical_target, which the planner's rules read without this
    module; a refusal is a RecordError here, with the same sentence.
    """
    try:
        return naming.canonical_target(target)
    except naming.GraphError as exc:
        raise RecordError(str(exc)) from exc


def chain(engagement: str) -> list[dict[str, Any]]:
    """The engagement's audit chain, read once under a shared lock and verified."""
    try:
        text = audit.read_text(engagement)
    except (OSError, UnicodeDecodeError, audit.AuditError) as exc:
        raise RecordError(f"audit chain for {engagement!r} cannot be read: {exc}") from exc
    if text is None:
        raise RecordError(f"no audit chain for {engagement!r}")
    try:
        return audit.verified_entries(text, engagement)
    except audit.AuditError as exc:
        raise RecordError(f"audit chain for {engagement!r} is broken: {exc}") from exc


Vouched = Iterator[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]


STATUSES = ("done", "failed")


def counted(engagement: str, upto: int | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """The chain head counted and the chain entries up to and including `upto` (every entry when None), from one read.

    The head is `{"seq", "hash"}` of the last entry counted, or None for an
    empty chain.
    """
    entries = chain(engagement)
    if upto is not None:
        if type(upto) is not int or not 0 <= upto < len(entries):
            raise RecordError(f"audit chain for {engagement!r} has no entry {upto!r}")
        entries = entries[: upto + 1]
    head = {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]} if entries else None
    return head, entries


def unmigrated(entries: list[dict[str, Any]], engagement: str) -> bool:
    """True when no migration sealed what the engagement wrote before its evidence key: a record its chain names from
    before that key, or any file still in its own folders of the plaintext layout (raw replies, loot, and the token,
    raw reply and loot handle keys), which no chain entry need name.

    Such a file is plaintext in the layout before sealing; `knight evidence migrate` seals it and appends
    `evidence_migrated`.
    """
    if any(entry.get("kind") == MIGRATED for entry in entries):
        return False
    if _plaintext_left(engagement):
        return True
    for entry in entries:
        if entry.get("kind") == keystore.KEY:
            return False
        data = entry.get("data")
        if entry.get("kind") in ("call", OSINT_FACTS) and isinstance(data, dict) and data.get("record") is not None:
            return True
    return False


def migrate_command(engagement: str) -> str:
    """The `knight evidence migrate` command for the engagement, with the two options it cannot run without."""
    return f"knight evidence migrate {engagement} --scope <its signed scope> --pub <the operator's public key>"


def migrate_refusal(engagement: str) -> str:
    """Why an engagement whose chain names plaintext records is refused, with the command that seals them."""
    return f"engagement {engagement} holds records written before its evidence was sealed; run: {migrate_command(engagement)}"


# The private key and name key of each engagement a reader unwrapped in this process, by $KNIGHT_HOME and engagement.
_UNWRAPPED: dict[tuple[str, str], tuple[evidence.PrivateKey, bytes]] = {}
# The passphrase source the command named for the whole process (`--passphrase-fd N`); empty means a terminal prompt.
# It is dropped, its passphrase zeroed, once a reader has unwrapped its key, and when the command ends.
_PASSPHRASE: list[keystore.FdPassphrase] = []


def passphrase_from(fd: int | None) -> None:
    """Read the passphrase, for every reader of this command, from file descriptor `fd`; None goes back to the prompt.

    The source it replaces is dropped first, so its passphrase is zeroed."""
    for source in _PASSPHRASE:
        source.drop()
    _PASSPHRASE.clear()
    if fd is not None:
        _PASSPHRASE.append(keystore.passphrase_fd(fd))


def passphrase() -> keystore.Ask:
    """The passphrase source of this command: the descriptor `passphrase_from` named, or a prompt on the terminal."""
    return _PASSPHRASE[0] if _PASSPHRASE else keystore.passphrase_prompt()


def forget() -> None:
    """Drop every key a reader unwrapped and every writer card handed out in this process, so the next use reads them again."""
    _UNWRAPPED.clear()
    keystore.forget()


# The most a sealed object holds before its body: the header (the magic, the version and the suite, then a kind of at
# most 32 bytes and an engagement id of at most 128, each after a length byte) and the sealed content key of the hybrid
# suite, the larger of the two suites. Rounded up; test_the_bound_counts_a_tag_for_every_chunk_and_the_longest_head
# works it from the format for the longest header and the longest sealed key of any suite evidence.py reads, so a new
# suite with a longer one fails there first, and test_no_sealed_file_of_a_capped_plaintext_is_past_the_bound holds it to sealed files.
SEALED_HEAD = 2048


def sealed_bound(limit: int) -> int:
    """The most bytes a sealed object takes on disk when its plaintext is `limit` bytes or fewer: the plaintext, one
    tag for each chunk of it (a plaintext of no bytes is one empty chunk) and SEALED_HEAD."""
    return limit + evidence.TAG * (limit // evidence.CHUNK + 1) + SEALED_HEAD


def open(engagement: str, custody: keystore.Custody | None = None) -> Reader:
    """The one reader of `engagement`'s sealed records and evidence.

    `custody` unwraps the root; by default the kind the engagement's `evidence_key` entry names (keystore.custody_of),
    taking a passphrase under passphrase custody from `passphrase()`: the command's `--passphrase-fd`, or a prompt on
    the terminal. Nothing is unwrapped until the first object is opened.
    """
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return Reader(engagement, custody)


def _refused_as_asked(data: dict[str, Any], call: dict[str, Any]) -> bool:
    """Whether `data` is the entry of a refused call whose target is there but is no text, such as 7 or a list, and names what
    `call` names. The dispatcher keeps such a target as the call gave it, so what was asked is not lost
    (dispatch._name_missing), and no call that was let through has one. Without this the one refusal stopped every later
    report of the engagement. The entry names the same value, or the fixed words for one that holds a secret
    or could not be searched, as for a text (read_record). One that holds a secret and stands in the entry as it was typed is
    still refused, since the report prints what the entry holds; a secret of a shape Knight learned later is none for that, or
    the entry an older Knight wrote would stop every report of its engagement (loot.as_before)."""
    asked, said = call.get("target"), data.get("target")
    if data.get("status") != "refused" or asked is None:
        return False
    if said == UNSEARCHED:
        return True
    from knight import loot

    def holds_a_secret() -> bool:
        return any(json.dumps(text) in json.dumps(asked) for text in loot.typed_secrets(call))

    if said == TYPED_SECRET:
        return holds_a_secret()
    with loot.as_before():
        return not holds_a_secret() and json.dumps(said) == json.dumps(asked)


class Reader:
    """Opens an engagement's sealed objects, then checks each against the hash its verified audit chain holds."""

    def __init__(self, engagement: str, custody: keystore.Custody | None = None) -> None:
        self.engagement = engagement
        self._custody = custody

    def _keys(self) -> tuple[evidence.PrivateKey, bytes]:
        held = _UNWRAPPED.get((str(home()), self.engagement))
        if held is not None:
            return held
        entries = chain(self.engagement)
        if unmigrated(entries, self.engagement):
            raise RecordError(migrate_refusal(self.engagement))
        prefix = f"the evidence key for {self.engagement} is unavailable"
        try:
            # The kind the key was made under, from its chain entry: knight.toml names the kind only for new keys.
            custody = self._custody or keystore.custody_of(entries, passphrase())
            with keystore.unwrapped(self.engagement, custody) as keys:
                held = (keys.private_key, keys.card.name_key)
        except keystore.KeystoreError as exc:
            message = str(exc)
            raise RecordError(message if message.startswith(prefix) else f"{prefix}: {message}") from exc
        _UNWRAPPED[(str(home()), self.engagement)] = held
        # The key is held for the rest of the command, so the passphrase that unwrapped it is not.
        for source in _PASSPHRASE:
            source.drop()
        return held

    def unlock(self) -> Reader:
        """Unwrap the engagement's root now, asking custody for it as the first opened object would; returns the reader.

        A command that runs replay calls unlocks before its first call (run.replay_reader), so the run loop, which never
        asks for a passphrase, reads the finding through a reader that already holds the key.
        """
        self._keys()
        return self

    @property
    def unlocked(self) -> bool:
        """Whether this process holds the engagement's unwrapped key, so opening an object asks custody for nothing."""
        return (str(home()), self.engagement) in _UNWRAPPED

    def _open(self, blob: bytes, kind: str, sha256: Any) -> bytes:
        """The plaintext of `blob`, sealed for this engagement as `kind`, once it hashes to `sha256`. EvidenceError otherwise."""
        private, _ = self._keys()
        return evidence.open_(private, blob, evidence.Header(self.engagement, kind), sha256)

    def read_record(self, data: dict[str, Any]) -> dict[str, Any]:
        """The run record one chain entry names, opened and checked against that entry."""
        name = data.get("record")
        if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
            raise RecordError(f"audit chain names a record that is not a plain file name: {name!r}")
        run_id = data.get("run_id")
        if not isinstance(run_id, str) or not paths.safe_id(run_id):
            raise RecordError(f"audit chain names a run id that cannot name a directory: {run_id!r}")
        # The key first: an engagement whose records predate sealing is refused with the migrate command.
        self._keys()
        path = run_dir(self.engagement, run_id) / name
        try:
            blob = path.read_bytes()
        except OSError as exc:
            raise RecordError(f"record {name} named in the audit chain is missing") from exc
        try:
            raw = self._open(blob, RUN, data.get("record_sha256"))
        except evidence.EvidenceError as exc:
            raise RecordError(f"record {name} does not match the hash in the audit chain; it was changed after the call, "
                              f"or it was not sealed for this engagement ({exc})") from exc
        try:
            body = _loads(raw)
        except (ValueError, RecursionError) as exc:
            raise RecordError(f"record {name} is not a JSON document") from exc
        if not isinstance(body, dict):
            raise RecordError(f"record {name} has no call with a target")
        call = body.get("call")
        # A call of lane re names the artifact it read in place of a target, one of lane cluster-audit its recorded file, and the entry
        # names the same one.
        about = "target" if not isinstance(call, dict) or "target" in call else "cluster_file" if "cluster_file" in call and "artifact" not in call else "artifact"
        if not isinstance(call, dict) or not (isinstance(call.get(about), str) or _refused_as_asked(data, call)):
            raise RecordError(f"record {name} has no call with a target")
        if call.get("engagement") != self.engagement or call.get("run_id") != run_id:
            raise RecordError(f"record {name} belongs to another engagement or run")
        said = data.get(about)
        if not isinstance(call[about], str):
            said = call[about]  # held to the entry above (_refused_as_asked)
        elif said == TYPED_SECRET and data.get("status") in ("refused", "halted"):
            # A refused call's target that holds a secret is withheld from its entry (run._record_call). The words stand for
            # this record's own target only when the same function says so of the sealed call.
            from knight import loot

            said = call[about] if call[about] in loot.typed_secrets(call) else said
        elif said == UNSEARCHED and data.get("status") in ("refused", "halted"):
            # The search raised, so no function can say it again: the entry's own hash of this record, held above, vouches.
            said = call[about]
        if call[about] != said or body.get("evidence_sha256") != data.get("evidence_sha256"):
            raise RecordError(f"record {name} does not match its audit chain entry")
        return body

    def vouched_records(self, upto: int | None = None, statuses: tuple[str, ...] = ("done",), run_id: str | None = None) -> tuple[dict[str, Any] | None, Vouched]:
        """The chain head counted and the (chain entry, entry data, record body) of every call in `statuses` the chain vouches for.

        By default only finished calls (`done`), the graph's rule for facts and
        jobs done. A reader that tracks failures, as the graph does for crawls,
        asks for `("done", "failed")` and reads each failed record's `failure`
        field (run.FAILURES) itself.

        Both come from one read of the chain (`counted`), so a reader that
        records the head (the graph does, as `chain_head`) names exactly the
        entries it read. With `upto`, only entries up to and including that
        sequence number count. With `run_id`, only that run's calls count, and
        the run is matched on the chain entry before any record is read. Records
        are opened as the iterator is consumed.
        """
        if not statuses or not set(statuses) <= set(STATUSES):
            raise RecordError(f"statuses must name call outcomes from {list(STATUSES)}")
        head, entries = counted(self.engagement, upto)

        def records() -> Vouched:
            for entry in entries:
                data = entry.get("data")
                if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") not in statuses:
                    continue
                if run_id is not None and data.get("run_id") != run_id:
                    continue
                yield entry, data, self.read_record(data)

        return head, records()

    def vouched_osint(self, upto: int | None = None) -> list[dict[str, Any]]:
        """Every OSINT facts record the audit chain vouches for, as `{"seq", **record}`, in chain order.

        A record is read only when a facts entry names it, and is refused when
        its plaintext no longer matches the hash the entry holds, when it is not
        a JSON mapping, when its engagement, run or source disagrees with the
        entry, or when the entry's evidence hash is not the record's own. Fields
        are not allowlisted: a record keeps every field osint._keep_facts writes.
        With `upto`, only entries up to and including that sequence number
        count, as in `counted`.
        """
        out = []
        _head, entries = counted(self.engagement, upto)
        for entry in entries:
            if entry.get("kind") != OSINT_FACTS:
                continue
            seq, data = entry.get("seq"), entry.get("data")
            name = data.get("record") if isinstance(data, dict) else None
            if not isinstance(data, dict) or not isinstance(name, str) or not OSINT_RECORD_NAME.fullmatch(name):
                raise RecordError(f"audit entry {seq} names no usable record")
            self._keys()
            path = osint_dir(self.engagement) / "records" / name
            try:
                blob = path.read_bytes()
            except OSError as exc:
                raise RecordError(f"record {name} named by audit entry {seq} cannot be read: {exc}") from exc
            digest = data.get("record_sha256")
            try:
                raw = self._open(blob, FACTS, digest)
            except evidence.EvidenceError as exc:
                raise RecordError(f"record {name} does not match the hash audit entry {seq} holds; it was changed after it "
                                  f"was written, or it was not sealed for this engagement ({exc})") from exc
            if data.get("evidence_sha256") != digest:
                raise RecordError(f"record {name} does not match its audit chain entry: entry {seq} names evidence that is not the record")
            try:
                body = _loads(raw)
            except (ValueError, RecursionError) as exc:
                raise RecordError(f"record {name} named by audit entry {seq} is not a JSON document") from exc
            if not isinstance(body, dict):
                raise RecordError(f"record {name} named by audit entry {seq} is not a JSON mapping")
            if body.get("engagement") != self.engagement:
                raise RecordError(f"record {name} named by audit entry {seq} belongs to another engagement")
            if body.get("run_id") != data.get("run_id") or body.get("source") != data.get("source"):
                raise RecordError(f"record {name} does not match its audit chain entry {seq}: its run or source differs")
            out.append({"seq": seq, **body})
        return out

    def evidence_digest(self, body: dict[str, Any], name: str) -> str:
        """The record's evidence hash, once the stored evidence is found, opens, and still matches it."""
        digest = body.get("evidence_sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise RecordError(f"record {name} has a bad evidence hash: {digest!r} is not a SHA-256 in lower-case hexadecimal, so it names no evidence hash Knight can check")
        _, name_key = self._keys()
        try:
            blob = evidence_path(self.engagement, name_key, digest).read_bytes()
        except OSError as exc:
            raise RecordError(f"evidence {digest} cited by record {name} is missing") from exc
        try:
            self._open(blob, EVIDENCE, digest)
        except evidence.EvidenceError as exc:
            raise RecordError(f"evidence {digest} cited by record {name} no longer matches its hash, or was not sealed for "
                              f"this engagement ({exc})") from exc
        return digest

    def evidence_bytes(self, body: dict[str, Any], name: str, limit: int) -> bytes:
        """The stored evidence a record names, opened: its bytes, once the evidence is found, opens for this engagement
        and still matches the record's hash. That is the check `evidence_digest` makes, refused in its words, and
        nothing is returned when it fails.

        `limit` is the most bytes the caller takes. A stored file larger than any plaintext of that size seals to
        (`sealed_bound`) is refused before it is opened, with no more asked of the file than that and one byte,
        and one that opens to more than `limit` bytes is refused too. The method is there for report lint (rules 10,
        13 and 14), the quarantined reader (reader.py), run.capture_member, which sends a stored capture to the call that reads
        it, artifacts.py, which hands over an artifact and takes the files of a package, and `knight output` (kept.py). No other code in Knight unseals a call's stored tool output and keeps its bytes (`query_detail` and
        `callback_detail` open other objects of this store), and tests/test_records.py fails when another shipped file
        names this method.
        """
        if type(limit) is not int or limit < 0:
            raise RecordError(f"evidence cited by record {name} was asked for with no size cap")
        digest = body.get("evidence_sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise RecordError(f"record {name} has a bad evidence hash: {digest!r} is not a SHA-256 in lower-case hexadecimal, so it names no evidence hash Knight can check")
        _, name_key = self._keys()
        bound = sealed_bound(limit)
        try:
            with evidence_path(self.engagement, name_key, digest).open("rb") as stored:
                # A read reserves room for all it is asked for, whatever the file holds, so it is asked for no more than
                # the file and one byte: a cap past what the machine holds then costs nothing.
                blob = stored.read(min(bound, os.fstat(stored.fileno()).st_size) + 1)
        except OSError as exc:
            raise RecordError(f"evidence {digest} cited by record {name} is missing") from exc
        larger = f"evidence {digest} cited by record {name} holds more than {limit} bytes, the most its reader takes"
        if len(blob) > bound:
            raise RecordError(larger)
        try:
            data = self._open(blob, EVIDENCE, digest)
        except evidence.EvidenceError as exc:
            raise RecordError(f"evidence {digest} cited by record {name} no longer matches its hash, or was not sealed for "
                              f"this engagement ({exc})") from exc
        if len(data) > limit:
            raise RecordError(larger)
        return data

    def query_detail(self, data: dict[str, Any]) -> dict[str, Any]:
        """The fetcher's own text for a question it failed or skipped, which an `osint_query` entry names by its hash
        (`detail_sha256`): opened, checked against that hash, and checked to be about the entry's question."""
        digest = data.get("detail_sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise RecordError(f"query {data.get('question')!r} names no detail: {digest!r} is not a SHA-256 in lower-case hexadecimal")
        _, name_key = self._keys()
        try:
            blob = evidence_path(self.engagement, name_key, digest).read_bytes()
        except OSError as exc:
            raise RecordError(f"the detail {digest} of query {data.get('question')!r} is missing") from exc
        try:
            body = _loads(self._open(blob, EVIDENCE, digest))
        except evidence.EvidenceError as exc:
            raise RecordError(f"the detail {digest} does not match its hash, or was not sealed for this engagement ({exc})") from exc
        except (ValueError, RecursionError) as exc:
            raise RecordError(f"the detail {digest} is not a JSON document") from exc
        if not isinstance(body, dict) or body.get("question") != data.get("question"):
            raise RecordError(f"the detail {digest} is not about query {data.get('question')!r}")
        return body

    def callback_detail(self, data: dict[str, Any]) -> dict[str, Any]:
        """The personal fields of a phone callback, which an `authority_check` entry names by the salted hash its fields
        hold (`personal_sha256`, callback.py): opened, checked against that hash, and checked to be a callback's details
        for this engagement. Only for showing them; nothing that decides reads them."""
        from knight import callback

        fields = data.get("fields") if isinstance(data, dict) else None
        digest = fields.get(callback.SEALED) if isinstance(fields, dict) else None
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise RecordError(f"the phone callback names no sealed details: {digest!r} is not a SHA-256 in lower-case hexadecimal")
        _, name_key = self._keys()
        try:
            blob = evidence_path(self.engagement, name_key, digest).read_bytes()
        except OSError as exc:
            raise RecordError(f"the sealed details {digest} of the phone callback are missing") from exc
        try:
            body = _loads(self._open(blob, EVIDENCE, digest))
        except evidence.EvidenceError as exc:
            raise RecordError(f"the sealed details {digest} do not match their hash, or were not sealed for this engagement ({exc})") from exc
        except (ValueError, RecursionError) as exc:
            raise RecordError(f"the sealed details {digest} are not a JSON document") from exc
        if not isinstance(body, dict) or set(body) != {"engagement", "salt", *callback.PERSONAL} or body.get("engagement") != self.engagement:
            raise RecordError(f"the sealed object {digest} is not the details of a phone callback of engagement {self.engagement}")
        return body

    def sealed(self, digest: str) -> bytes:
        """The raw reply kept under `digest`, opened and checked against that hash. Only a SHA-256 names one."""
        _check_digest(digest)
        _, name_key = self._keys()
        try:
            blob = (osint_dir(self.engagement) / "raw" / evidence.name(name_key, RAW, digest)).read_bytes()
        except OSError as exc:
            raise RecordError(f"raw reply {digest} cannot be read: {exc}") from exc
        try:
            return self._open(blob, RAW, digest)
        except evidence.EvidenceError as exc:
            raise RecordError(f"raw reply {digest} does not match its hash, or was not sealed for this engagement ({exc})") from exc


# --- the plaintext layout before sealing -----------------------------------------
#
# An older Knight sealed nothing. Tool output lay under `evidence/<sha256>` and run records under
# `runs/<run_id>/`, both shared by every engagement, so one file may be named by several chains. Each engagement kept
# `osint/<engagement>/` (facts records under `records/`, raw replies under `raw/` sealed with AES-256-GCM under its
# `raw.key`, and its token key `token.key`) and `loot/<engagement>/` (one JSON file per secret, and its handle key
# `handle.key`). `knight evidence migrate` (migrate.py) seals them through the functions below, which are the only code
# that reads that layout; no reader opens it.

TOKEN_KEY, RAW_KEY, HANDLE_KEY = "token.key", "raw.key", "handle.key"
_PLAINTEXT_FOLDERS = ("evidence", "runs", "osint", "loot")


@dataclass(frozen=True)
class Plaintext:
    """One file of the plaintext layout: its kind (EVIDENCE, RUN, FACTS, RAW or LOOT), where it lies, and its name.

    `name` is the record's file name, the SHA-256 of tool output or of a raw reply, or a loot handle. `sha256` is what
    its plaintext must hash to; a loot file has none, since no chain entry names one.
    """

    kind: str
    path: Path
    name: str
    sha256: str | None
    run_id: str | None = None


def _plaintext_folder(top: str, engagement: str) -> Path:
    if not isinstance(engagement, str) or not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / top / engagement


def _plaintext_evidence(digest: Any, seq: Any) -> Plaintext:
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise RecordError(f"audit entry {seq} names evidence {digest!r} that is not a SHA-256 in lower-case hexadecimal")
    return Plaintext(EVIDENCE, home() / "evidence" / digest, digest, digest)


def _stderr(record: Plaintext) -> str | None:
    """The standard error output a plaintext run record names, once the record matches its hash; None otherwise."""
    try:
        raw = record.path.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(raw).hexdigest() != record.sha256:
        return None
    try:
        body = _loads(raw)
    except (ValueError, RecursionError):
        return None
    digest = body.get("stderr_sha256") if isinstance(body, dict) else None
    return digest if isinstance(digest, str) and SHA256.fullmatch(digest) else None


def plaintext_named(engagement: str, entries: list[dict[str, Any]]) -> list[Plaintext]:
    """Every plaintext file the engagement's chain names before its evidence key, and every file of its own folders.

    A call names its run record and its output, and its record names its standard error; a facts entry names its
    record and the copy kept in the evidence store. The engagement's raw replies and loot are its own. Files are
    listed whether or not they are still there. A chain entry that names a file Knight cannot place raises RecordError.
    """
    found: dict[Path, Plaintext] = {}

    def add(item: Plaintext) -> None:
        found.setdefault(item.path, item)

    for entry in entries:
        kind, seq, data = entry.get("kind"), entry.get("seq"), entry.get("data")
        if kind == keystore.KEY:
            break
        if kind not in ("call", OSINT_FACTS) or not isinstance(data, dict) or data.get("record") is None:
            continue
        name, digest = data.get("record"), data.get("record_sha256")
        if not isinstance(digest, str) or not SHA256.fullmatch(digest):
            raise RecordError(f"audit entry {seq} names a record with no SHA-256")
        if kind == "call":
            run_id = data.get("run_id")
            if not isinstance(name, str) or not RECORD_NAME.fullmatch(name) or not isinstance(run_id, str) \
                    or not paths.safe_id(run_id):
                raise RecordError(f"audit entry {seq} names a run record Knight cannot place")
            record = Plaintext(RUN, home() / "runs" / run_id / name, name, digest, run_id)
            add(record)
            for named in (data.get("evidence_sha256"), _stderr(record)):
                if named is not None:
                    add(_plaintext_evidence(named, seq))
        else:
            if not isinstance(name, str) or not OSINT_RECORD_NAME.fullmatch(name):
                raise RecordError(f"audit entry {seq} names a facts record Knight cannot place")
            add(Plaintext(FACTS, _plaintext_folder("osint", engagement) / "records" / name, name, digest))
            if data.get("evidence_sha256") is not None:
                add(_plaintext_evidence(data.get("evidence_sha256"), seq))
    raw = _plaintext_folder("osint", engagement) / "raw"
    for path in sorted(raw.iterdir()) if raw.is_dir() else []:
        if SHA256.fullmatch(path.name):
            add(Plaintext(RAW, path, path.name, path.name))
    folder = _plaintext_folder("loot", engagement)
    for path in sorted(folder.iterdir()) if folder.is_dir() else []:
        if path.suffix == ".json" and LOOT_HANDLE.fullmatch(path.stem):
            add(Plaintext(LOOT, path, path.stem, None))
    return list(found.values())


def _plaintext_left(engagement: str) -> bool:
    """Whether the engagement's own folders of the plaintext layout still hold a file, a link counted as one."""
    for folder in (_plaintext_folder("osint", engagement), _plaintext_folder("loot", engagement)):
        if folder.is_symlink():
            return True
        if folder.is_dir() and any(path.is_symlink() or path.is_file() for path in folder.rglob("*")):
            return True
    return False


def plaintext_key_files(engagement: str) -> list[Path]:
    """The plaintext key files the engagement kept that are still there: its token, raw reply and loot handle keys."""
    osint, loot = _plaintext_folder("osint", engagement), _plaintext_folder("loot", engagement)
    return [path for path in (osint / TOKEN_KEY, osint / RAW_KEY, loot / HANDLE_KEY) if path.is_file()]


def plaintext_raw_keys() -> list[Path]:
    """Every engagement's raw reply key of the plaintext layout still in the home, which opens that layout's raw replies, sorted."""
    return sorted(home().joinpath("osint").glob(f"*/{RAW_KEY}"))


def _plaintext_key(path: Path) -> bytes | None:
    try:
        key = path.read_bytes()
    except FileNotFoundError:
        return None
    if len(key) != 32:
        raise RecordError(f"{path} does not hold a 32-byte key")
    return key


def plaintext_keys(engagement: str) -> dict[str, bytes]:
    """The token key and loot handle key the engagement kept before sealing, by the use keystore.USES names."""
    held = {"tokens": _plaintext_key(_plaintext_folder("osint", engagement) / TOKEN_KEY),
            "loot-handles": _plaintext_key(_plaintext_folder("loot", engagement) / HANDLE_KEY)}
    return {use: key for use, key in held.items() if key is not None}


def sealed_twin(engagement: str, name_key: bytes, item: Plaintext) -> Path:
    """Where the engagement keeps `item` sealed: the place its writer would have put it."""
    if item.kind == EVIDENCE:
        return evidence_path(engagement, name_key, item.name)
    if item.kind == RUN:
        return run_dir(engagement, item.run_id or "") / item.name
    if item.kind == FACTS:
        return osint_dir(engagement) / "records" / item.name
    if item.kind == RAW:
        _check_digest(item.name)
        return osint_dir(engagement) / "raw" / evidence.name(name_key, RAW, item.name)
    if item.kind == LOOT:
        return loot_path(engagement, name_key, item.name)
    raise RecordError(f"{item.kind!r} is not a kind of plaintext file")


def _plaintext_raw(engagement: str, item: Plaintext, blob: bytes) -> bytes:
    key = _plaintext_key(_plaintext_folder("osint", engagement) / RAW_KEY)
    if key is None:
        raise RecordError(f"raw reply {item.path} cannot be opened: the engagement's {RAW_KEY} is gone")
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], f"{engagement}:{item.name}".encode())
    except (InvalidTag, ValueError) as exc:
        raise RecordError(f"raw reply {item.path} does not open under the engagement's {RAW_KEY}") from exc


def seal_plaintext(engagement: str, card: keystore.WriterCard, item: Plaintext) -> str:
    """Seal one plaintext file under the engagement's key, beside nothing it replaces; returns what happened.

    `sealed` once written, `already` when its sealed name exists (a migration cut short wrote it, whole), `missing`
    when the plaintext is gone. A file whose plaintext does not match the hash its chain entry holds, or a loot file
    that is not the secret its name says, raises RecordError, and nothing is written for it. The sealed file takes its
    name only once every byte is written, so a sealed name always holds a whole object.
    """
    target = sealed_twin(engagement, card.name_key, item)
    if target.exists():
        return "already"
    try:
        blob = item.path.read_bytes()
    except FileNotFoundError:
        return "missing"
    data = _plaintext_raw(engagement, item, blob) if item.kind == RAW else blob
    if item.sha256 is not None and hashlib.sha256(data).hexdigest() != item.sha256:
        raise RecordError(f"{item.path} does not match the hash its audit chain holds; it was changed after it was "
                          "written, so it is not sealed, and nothing is deleted")
    if item.kind == LOOT:
        try:
            body = _loads(data)
        except (ValueError, RecursionError) as exc:
            raise RecordError(f"loot file {item.path} is not a JSON document") from exc
        if not isinstance(body, dict) or body.get("handle") != item.name:
            raise RecordError(f"loot file {item.path} does not hold the secret its name says")
    # Through the one sealing helper with the card migrate read once, so a close that lands during the migration's loop
    # refuses this file in the closed words and never puts the removed folder back (X-seal-after-close).
    with _sealing(engagement, target.parent, lambda _engagement: card) as seal:
        paths.replace_private(target, _seal(seal.card, item.kind, data))
        seal.own(target)
    return "sealed"


def plaintext_files() -> list[Path]:
    """Every file left in the plaintext layout, links included and never followed."""
    found = []
    for top in _PLAINTEXT_FOLDERS:
        folder = home() / top
        if folder.is_dir() and not folder.is_symlink():
            found += [path for path in folder.rglob("*") if path.is_symlink() or path.is_file()]
    return sorted(found)


def plaintext_remove(path: Path) -> None:
    """Delete one plaintext file, then each folder above it the deletion left empty, up to $KNIGHT_HOME."""
    try:
        parts = path.relative_to(home()).parts
    except ValueError:
        parts = ()
    if len(parts) < 2 or parts[0] not in _PLAINTEXT_FOLDERS or ".." in parts:
        raise RecordError(f"{path} is not in the plaintext layout")
    path.unlink(missing_ok=True)
    folder = path.parent
    while folder != home():
        try:
            folder.rmdir()
        except OSError:
            break
        folder = folder.parent


def plaintext_loot(engagement: str) -> Path:
    """The engagement's loot folder in the plaintext layout, with its handle key: close deletes it whole (close.py)."""
    return _plaintext_folder("loot", engagement)


def plaintext_osint(engagement: str) -> Path:
    """The engagement's OSINT folder in the plaintext layout (facts records, raw replies, raw.key, token.key): close
    deletes it whole (close.py)."""
    return _plaintext_folder("osint", engagement)


def plaintext_plans(engagement: str) -> Path:
    """The engagement's plans folder of an older Knight, which holds plaintext plans: close names it as kept and
    never reads it (close.py). No reader opens it; read_plan refuses a plaintext plan."""
    return _plaintext_folder(PLANS, engagement)
