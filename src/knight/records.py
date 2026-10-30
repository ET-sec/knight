"""Records the audit chain vouches for: the one module that names Knight's evidence folders, writes records and reads them back.

Every evidence folder under $KNIGHT_HOME is named here and nowhere else:
`evidence/` (tool output kept under its SHA-256), `runs/<run_id>/` (run
records), `osint/<engagement>/` with its `records/` and `raw/` folders,
`loot/<engagement>/` (the secrets loot.py moved out of run records, under
their handles), and `reports/<engagement>/` (the reports `knight report
render` wrote). The writers (`store_evidence`, `write_run_record`,
`write_osint_record`, `keep_sealed`, `write_report`, and loot.py through
`loot_dir`) are the only code that puts files there, and the readers below
are the only code that reads them, with two exceptions. loot.py reads and
writes its own files under `loot_dir`, the engagement's `handle.key` and one
file per handle, itself, and `findings.collect` reaches them through
`loot.scrub`. report.py is the second: `report.lint` and `report.sign` read
a report file by the path the operator gives, which may be under
`reports/`. A change to how these folders are read, such as decryption, has
to cover loot.py and those two report readers too.

The engagement's audit chain is the index. It is read once and verified,
and every finished call in it names its run record and that record's
SHA-256. `vouched_records` reads exactly the records the chain names: a
record the chain does not name is never read, and a record whose bytes no
longer match its hash, whose shape is wrong, or that disagrees with its
chain entry (engagement, run, target or evidence hash) stops the reader.
`evidence_digest` checks a record's stored evidence the same way, and
`vouched_osint` does the same for OSINT facts records. Editing or planting a
record alone therefore cannot add, change or hide a fact. Someone who can
also rewrite or truncate the chain can, until the chain head is anchored
outside the machine (docs/threat-model.md 4.7, Gap).

The attack graph, `knight findings`, `knight pages`, `knight assets`,
`knight osint list` and the report read through this module.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from knight import approval, audit, paths

RECORD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\.json")
# The name report.write gives a rendered report: the head it is pinned at, its tier and the start of its SHA-256.
REPORT_NAME = re.compile(r"at[0-9]{1,12}-[a-z]{1,16}-[0-9a-f]{12}\.md")
# The name osint._keep_facts gives a facts record: its time stamp and the source.
OSINT_RECORD_NAME = re.compile(r"[0-9TZ]+-[a-z0-9_-]+\.json")
SHA256 = re.compile(r"[0-9a-f]{64}")
# The audit chain kind of an OSINT facts entry (osint.FACTS).
OSINT_FACTS = "osint_facts"


class RecordError(Exception):
    """A record or its evidence cannot be read from what the audit chain vouches for."""


# --- where things live ------------------------------------------------------------


def home() -> Path:
    """$KNIGHT_HOME: the folder that holds the approvals ledger, as audit._home reads it."""
    return approval.default_ledger().parent


def evidence_path(digest: str) -> Path:
    """Where the evidence stored under `digest` lives. Only a SHA-256 in lower-case hexadecimal names one."""
    if not SHA256.fullmatch(digest):
        raise RecordError(f"evidence name {digest!r} is not a SHA-256 in lower-case hexadecimal")
    return home() / "evidence" / digest


def run_dir(run_id: str) -> Path:
    """The folder that holds one run's records."""
    if not paths.safe_id(run_id):
        raise RecordError(f"run id {run_id!r} cannot name a directory")
    return home() / "runs" / run_id


def osint_dir(engagement: str) -> Path:
    """The folder that holds one engagement's OSINT records, raw replies and keys."""
    if not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / "osint" / engagement


def loot_dir(engagement: str) -> Path:
    """The folder that holds one engagement's loot: the handle key and one owner-only file per secret loot.py moved out of a record."""
    if not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / "loot" / engagement


def report_dir(engagement: str) -> Path:
    """The folder that holds one engagement's rendered reports, owner-only."""
    if not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / "reports" / engagement


def engagement_dir(engagement: str) -> Path:
    """The folder that holds one engagement's sealed store and keys. The `.noindex` suffix keeps Spotlight out of it."""
    if not paths.safe_id(engagement):
        raise RecordError(f"engagement id {engagement!r} cannot name a folder")
    return home() / "engagements" / f"{engagement}.noindex"


def keys_dir(engagement: str) -> Path:
    """The folder that holds one engagement's wrapped root and writer card, which keystore.py writes and reads."""
    return engagement_dir(engagement) / "keys"


# --- writers ----------------------------------------------------------------------


def store_evidence(data: bytes) -> str:
    """Keep tool output under its SHA-256, owner-only. Identical output is stored once."""
    digest = hashlib.sha256(data).hexdigest()
    paths.private_dir(home() / "evidence")
    path = evidence_path(digest)
    if not path.exists():
        paths.write_private(path, data)
    return digest


def write_run_record(run_id: str, name: str, raw: bytes) -> tuple[Path, str]:
    """Write a new run record owner-only; returns its path and the SHA-256 of the bytes written, hashed in memory."""
    if not RECORD_NAME.fullmatch(name):
        raise RecordError(f"run record name {name!r} is not a plain file name")
    path = paths.private_dir(run_dir(run_id)) / name
    paths.write_private(path, raw)
    return path, hashlib.sha256(raw).hexdigest()


def write_osint_record(engagement: str, name: str, raw: bytes) -> tuple[Path, str]:
    """Write a new OSINT facts record owner-only; returns its path and the SHA-256 of the bytes written."""
    if not OSINT_RECORD_NAME.fullmatch(name):
        raise RecordError(f"OSINT record name {name!r} is not a time stamp and a source")
    path = paths.private_dir(osint_dir(engagement) / "records") / name
    paths.write_private(path, raw)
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


def _sealed_path(engagement: str, digest: str) -> Path:
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise RecordError(f"raw reply name {digest!r} is not a SHA-256 in lower-case hexadecimal")
    return osint_dir(engagement) / "raw" / digest


def keep_sealed(engagement: str, digest: str, blob: bytes) -> Path:
    """Keep an encrypted raw reply under the SHA-256 of its plain text, owner-only. One already kept stays as it is."""
    path = _sealed_path(engagement, digest)
    paths.private_dir(path.parent)
    try:
        paths.write_private(path, blob)
    except FileExistsError:
        pass
    return path


def sealed(engagement: str, digest: str) -> bytes:
    """The encrypted raw reply kept under `digest`, still sealed; the caller decrypts it and checks its hash."""
    path = _sealed_path(engagement, digest)
    try:
        return path.read_bytes()
    except OSError as exc:
        raise RecordError(f"raw reply {digest} cannot be read: {exc}") from exc


def canonical_target(target: str) -> str:
    """The gate's spelling of a target: lower case, one trailing dot removed, IP addresses canonical.

    Names must be ASCII, since Python and the gate lower-case some non-ASCII
    letters differently. An IPv4-mapped IPv6 address reads as its IPv4
    address, and an IPv6 zone is refused, as free text. graph.canonical_target
    wraps this one.
    """
    if not target.isascii():
        raise RecordError(f"target {target!r} is not ASCII; refused")
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    if getattr(ip, "scope_id", None):
        raise RecordError(f"address {target!r} carries an IPv6 zone, which is free text; refused")
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def chain(engagement: str) -> list[dict[str, Any]]:
    """The engagement's audit chain, read once under a shared lock and verified."""
    try:
        text = audit.read_text(engagement)
    except (OSError, UnicodeDecodeError, audit.AuditError) as exc:
        raise RecordError(f"audit chain for {engagement!r} cannot be read: {exc}") from exc
    if text is None:
        raise RecordError(f"no audit chain for {engagement!r}")
    try:
        return audit.verified_entries(text)
    except audit.AuditError as exc:
        raise RecordError(f"audit chain for {engagement!r} is broken: {exc}") from exc


def read_record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
    """The run record one chain entry names, checked against that entry."""
    name = data.get("record")
    if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
        raise RecordError(f"audit chain names a record that is not a plain file name: {name!r}")
    run_id = data.get("run_id")
    if not isinstance(run_id, str) or not paths.safe_id(run_id):
        raise RecordError(f"audit chain names a run id that cannot name a directory: {run_id!r}")
    path = run_dir(run_id) / name
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise RecordError(f"record {name} named in the audit chain is missing") from exc
    if hashlib.sha256(raw).hexdigest() != data.get("record_sha256"):
        raise RecordError(f"record {name} does not match the hash in the audit chain; it was changed after the call")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise RecordError(f"record {name} is not a JSON document") from exc
    if not isinstance(body, dict):
        raise RecordError(f"record {name} has no call with a target")
    call = body.get("call")
    if not isinstance(call, dict) or not isinstance(call.get("target"), str):
        raise RecordError(f"record {name} has no call with a target")
    if call.get("engagement") != engagement or call.get("run_id") != run_id:
        raise RecordError(f"record {name} belongs to another engagement or run")
    if call["target"] != data.get("target") or body.get("evidence_sha256") != data.get("evidence_sha256"):
        raise RecordError(f"record {name} does not match its audit chain entry")
    return body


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


def vouched_records(engagement: str, upto: int | None = None, statuses: tuple[str, ...] = ("done",), run_id: str | None = None) -> tuple[dict[str, Any] | None, Vouched]:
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
    are read as the iterator is consumed.
    """
    if not statuses or not set(statuses) <= set(STATUSES):
        raise RecordError(f"statuses must name call outcomes from {list(STATUSES)}")
    head, entries = counted(engagement, upto)

    def records() -> Vouched:
        for entry in entries:
            data = entry.get("data")
            if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") not in statuses:
                continue
            if run_id is not None and data.get("run_id") != run_id:
                continue
            yield entry, data, read_record(engagement, data)

    return head, records()


def vouched_osint(engagement: str, upto: int | None = None) -> list[dict[str, Any]]:
    """Every OSINT facts record the audit chain vouches for, as `{"seq", **record}`, in chain order.

    A record is read only when a facts entry names it, and is refused when
    its bytes no longer match the hash the entry holds, when it is not a JSON
    mapping, when its engagement, run or source disagrees with the entry, or
    when the entry's evidence hash is not the record's own. Fields are not
    allowlisted: a record keeps every field osint._keep_facts writes. With
    `upto`, only entries up to and including that sequence number count, as
    in `counted`.
    """
    out = []
    _head, entries = counted(engagement, upto)
    for entry in entries:
        if entry.get("kind") != OSINT_FACTS:
            continue
        seq, data = entry.get("seq"), entry.get("data")
        name = data.get("record") if isinstance(data, dict) else None
        if not isinstance(data, dict) or not isinstance(name, str) or not OSINT_RECORD_NAME.fullmatch(name):
            raise RecordError(f"audit entry {seq} names no usable record")
        path = osint_dir(engagement) / "records" / name
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise RecordError(f"record {name} named by audit entry {seq} cannot be read: {exc}") from exc
        digest = hashlib.sha256(raw).hexdigest()
        if digest != data.get("record_sha256"):
            raise RecordError(f"record {name} does not match the hash audit entry {seq} holds; it was changed after it was written")
        if data.get("evidence_sha256") != digest:
            raise RecordError(f"record {name} does not match its audit chain entry: entry {seq} names evidence that is not the record")
        try:
            body = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise RecordError(f"record {name} named by audit entry {seq} is not a JSON document") from exc
        if not isinstance(body, dict):
            raise RecordError(f"record {name} named by audit entry {seq} is not a JSON mapping")
        if body.get("engagement") != engagement:
            raise RecordError(f"record {name} named by audit entry {seq} belongs to another engagement")
        if body.get("run_id") != data.get("run_id") or body.get("source") != data.get("source"):
            raise RecordError(f"record {name} does not match its audit chain entry {seq}: its run or source differs")
        out.append({"seq": seq, **body})
    return out


def evidence_digest(body: dict[str, Any], name: str) -> str:
    """The record's evidence hash, once the stored evidence is found and still matches it."""
    digest = body.get("evidence_sha256")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise RecordError(f"record {name} has a bad evidence hash: {digest!r} is not a SHA-256 in lower-case hexadecimal, so it names no evidence hash Knight can check")
    try:
        data = evidence_path(digest).read_bytes()
    except OSError as exc:
        raise RecordError(f"evidence {digest} cited by record {name} is missing") from exc
    if hashlib.sha256(data).hexdigest() != digest:
        raise RecordError(f"evidence {digest} cited by record {name} no longer matches its hash")
    return digest
