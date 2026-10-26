"""Run records the audit chain vouches for: the one way any reader reaches them.

The engagement's audit chain is the index. It is read once and verified,
and every finished call in it names its run record and that record's
SHA-256. `vouched_records` reads exactly the records the chain names: a
record the chain does not name is never read, and a record whose bytes no
longer match its hash, whose shape is wrong, or that disagrees with its
chain entry (engagement, run, target or evidence hash) stops the reader.
`evidence_digest` checks a record's stored evidence the same way. Editing
or planting a run record alone therefore cannot add, change or hide a fact.
Someone who can also rewrite or truncate the chain can, until the chain head
is anchored outside the machine (docs/threat-model.md 4.7, Gap).

`knight findings` reads through this module; the attack graph moves onto it
next, with its target spelling, `canonical_target`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator
from typing import Any

from knight import audit, paths, run

RECORD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\.json")
SHA256 = re.compile(r"[0-9a-f]{64}")


class RecordError(Exception):
    """A record or its evidence cannot be read from what the audit chain vouches for."""


def canonical_target(target: str) -> str:
    """The gate's spelling of a target: lower case, one trailing dot removed, IP addresses canonical.

    Names must be ASCII, since Python and the gate lower-case some non-ASCII
    letters differently. An IPv4-mapped IPv6 address reads as its IPv4
    address, and an IPv6 zone is refused, as free text. The same rule as
    graph.canonical_target, which moves here when the graph does.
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
    path = run.knight_home() / "runs" / run_id / name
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


def vouched_records(engagement: str, upto: int | None = None, statuses: tuple[str, ...] = ("done",)) -> tuple[dict[str, Any] | None, Vouched]:
    """The chain head counted and the (chain entry, entry data, record body) of every call in `statuses` the chain vouches for.

    By default only finished calls (`done`), the graph's rule for facts and
    jobs done. A reader that tracks failures, as the graph does for crawls,
    asks for `("done", "failed")` and reads each failed record's `failure`
    field (run.FAILURES) itself.

    Both come from one read of the chain, so a reader that records the head
    (the graph does, as `chain_head`) names exactly the entries it read. The
    head is `{"seq", "hash"}` of the last entry counted, or None for an empty
    chain. With `upto`, only entries up to and including that sequence number
    count. Records are read as the iterator is consumed.
    """
    if not statuses or not set(statuses) <= set(STATUSES):
        raise RecordError(f"statuses must name call outcomes from {list(STATUSES)}")
    entries = chain(engagement)
    if upto is not None:
        if type(upto) is not int or not 0 <= upto < len(entries):
            raise RecordError(f"audit chain for {engagement!r} has no entry {upto!r}")
        entries = entries[: upto + 1]
    head = {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]} if entries else None

    def records() -> Vouched:
        for entry in entries:
            data = entry.get("data")
            if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") not in statuses:
                continue
            yield entry, data, read_record(engagement, data)

    return head, records()


def evidence_digest(body: dict[str, Any], name: str) -> str:
    """The record's evidence hash, once the stored evidence is found and still matches it."""
    digest = body.get("evidence_sha256")
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise RecordError(f"record {name} has a bad evidence hash: {digest!r} is not a SHA-256 in lower-case hexadecimal")
    try:
        data = (run.knight_home() / "evidence" / digest).read_bytes()
    except OSError as exc:
        raise RecordError(f"evidence {digest} cited by record {name} is missing") from exc
    if hashlib.sha256(data).hexdigest() != digest:
        raise RecordError(f"evidence {digest} cited by record {name} no longer matches its hash")
    return digest
