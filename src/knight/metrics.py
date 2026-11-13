"""Metrics for one engagement at one audit chain head, scored against a lab answer key.

`load_key` reads an answer key such as lab/answer-key.yaml and refuses, in
fixed words that quote nothing the file holds, a field version 1 does not
define, a field it lacks, a value of the wrong type, an empty list, a list
that repeats an item and any version but 1. `score` is pure: it takes the
findings and the graph's service nodes as the chain held them at the head,
the key and the head, and returns a `knight.metrics/1` document. `compute`
is the thin reader in front of it: it reads `findings.collect`, as
`report.sign` reads it for the report renderer it is given, and
`graph.build` at the head it is given, and the `finding_rejected` entries up
to it, and writes nothing to the chain. The key is a ZAP answer key, so
`compute` refuses, naming the lane, an engagement that holds a finding of
any lane but web. `render` gives the document's
canonical bytes: JSON with sorted keys, a two-space indent and a trailing
newline, holding whole numbers and text only.

Findings are counted as `report.sign` counts the lists it signs: verified is
a finding with status verified that no `finding_rejected` entry names;
dropped is one with status dropped, or verified and named by a rejection;
candidates are the rest. A false positive is a verified or candidate finding
whose Zed Attack Proxy (ZAP) rule the key does not list, or whose origin (the
target the gate approved and its port) is not the key's, and an open service
the scans report on a host, port or protocol the key does not list. Coverage
is found over expected, as two whole numbers each, so nothing is divided: a
port the key lists is found when the chain holds an open service on the key's
host and protocol at that port, and a rule is found when any finding, of any
status, carries its rule id.

The document names the chain head it was scored at and the Secure Hash
Algorithm 256 (SHA-256) digest of the key file, so a reader can tell which
chain and which key gave the numbers. It is not signed.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight import findings, graph, records, report, sarif
from knight.naming import GraphError

SCHEMA = "knight.metrics/1"
KEY_VERSION = 1
# The chain entry that drops a verified finding, the kind report.sign reads for the same purpose.
REJECTED = findings.REJECTED
NOTE = ("Every number here is counted from the tool output the audit chain recorded up to the head named here, "
        "scored against the answer key named by its SHA-256; the key is pinned to recorded output.")
PORTS = range(1, 65536)


class MetricsError(ValueError):
    pass


@dataclass(frozen=True)
class Key:
    """An answer key `load_key` checked: its data and the SHA-256 of the file's bytes."""

    data: dict[str, Any]
    sha256: str


def _mapping(value: Any, where: str, fields: dict[str, Callable[[Any, str], None]]) -> None:
    """Refuse `value` unless it is a mapping with exactly `fields`, each checked by its function."""
    if not isinstance(value, dict):
        raise MetricsError(f"the answer key's {where} must be a mapping")
    if set(value) - set(fields):
        raise MetricsError(f"the answer key's {where} holds a field version {KEY_VERSION} does not define")
    if set(fields) - set(value):
        raise MetricsError(f"the answer key's {where} lacks a field version {KEY_VERSION} needs")
    for name, check in fields.items():
        check(value[name], f"{where}.{name}" if where != "top level" else name)


def _text(value: Any, where: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise MetricsError(f"the answer key's {where} must be text")


def _port(value: Any, where: str) -> None:
    if type(value) is not int or value not in PORTS:
        raise MetricsError(f"the answer key's {where} must be a whole number from 1 to 65535")


def _rule_id(value: Any, where: str) -> None:
    if type(value) is not int or value < 1:
        raise MetricsError(f"the answer key's {where} must be a whole number above 0")


def _protocol(value: Any, where: str) -> None:
    if value not in graph.PROTOCOLS:
        raise MetricsError(f"the answer key's {where} must be one of {', '.join(graph.PROTOCOLS)}")


def _items(value: Any, where: str) -> list[Any]:
    if not isinstance(value, list) or not value:
        raise MetricsError(f"the answer key's {where} must be a list with at least one item")
    return value


def _open_ports(value: Any, where: str) -> None:
    for i, port in enumerate(_items(value, where)):
        _port(port, f"{where}[{i}]")
    if len(set(value)) != len(value):
        raise MetricsError(f"the answer key's {where} repeats an item")


def _rule(value: Any, where: str) -> None:
    _mapping(value, where, {"id": _rule_id, "name": _text, "risk": _text})


def _rules(value: Any, where: str) -> None:
    for i, rule in enumerate(_items(value, where)):
        _rule(rule, f"{where}[{i}]")
    if len({rule["id"] for rule in value}) != len(value):
        raise MetricsError(f"the answer key's {where} repeats a rule id")


def _version(value: Any, where: str) -> None:
    if type(value) is not int or value != KEY_VERSION:
        raise MetricsError(f"the answer key is for version {KEY_VERSION} only; this file names another version")


def _lab(value: Any, where: str) -> None:
    _mapping(value, where, {"host": _text, "port": _port, "protocol": _protocol, "state": _text, "service": _text, "juice_shop": _text})


def _ports(value: Any, where: str) -> None:
    _mapping(value, where, {"scanned": _text, "open": _open_ports})


def _zap(value: Any, where: str) -> None:
    _mapping(value, where, {"rules": _rules})


TOP: dict[str, Callable[[Any, str], None]] = {"version": _version, "lab": _lab, "ports": _ports, "zap_baseline": _zap}


def load_key(path: Path) -> Key:
    """The answer key at `path`, checked against version 1; MetricsError in fixed words when it breaks a rule."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise MetricsError(f"the answer key {path} cannot be read: {exc.strerror or type(exc).__name__}") from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MetricsError(f"the answer key {path} is not UTF-8") from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise MetricsError(f"the answer key {path} is not YAML") from exc
    if not isinstance(data, dict):
        raise MetricsError(f"the answer key {path} must be a mapping")
    # The version first, so a key of another version is refused as that and not for the fields it holds.
    _version(data.get("version"), "version")
    _mapping(data, "top level", TOP)
    return Key(data=data, sha256=hashlib.sha256(raw).hexdigest())


def _head(head: Any) -> dict[str, Any]:
    if (not isinstance(head, dict) or set(head) != {"seq", "hash"} or type(head["seq"]) is not int or head["seq"] < 0
            or not isinstance(head["hash"], str) or not head["hash"]):
        raise MetricsError("the head given names no chain head: it needs a whole sequence number and a hash")
    return {"seq": head["seq"], "hash": head["hash"]}


def score(found: Iterable[dict[str, Any]], services: Iterable[dict[str, Any]], key: Key, head: dict[str, Any],
          rejected: Iterable[str] = ()) -> dict[str, Any]:
    """The `knight.metrics/1` document for the findings `found` and the graph's service nodes `services`, as the chain
    held them at `head`, against `key`; `rejected` holds the ids the `finding_rejected` entries up to `head` name."""
    at = _head(head)
    named = set(rejected)
    lab = key.data["lab"]
    expected_ports = list(key.data["ports"]["open"])
    expected_rules = [rule["id"] for rule in key.data["zap_baseline"]["rules"]]
    counts = {"verified": 0, "dropped": 0, "candidate": 0}
    wrong: list[str] = []
    raised: set[int] = set()
    for f in found:
        status, fid = f.get("status"), str(f["id"])
        rule = f["standards"]["zap_plugin_id"]
        raised.add(rule)
        if status == "dropped" or (status == "verified" and fid in named):
            counts["dropped"] += 1
            continue
        if status not in ("verified", "candidate"):
            raise MetricsError("a finding holds a status the scorer does not know")
        counts[status] += 1
        if rule not in expected_rules or (f["target"], f["location"]["port"]) != (lab["host"], lab["port"]):
            wrong.append(fid)
    seen: set[int] = set()
    extra: list[str] = []
    for s in services:
        if s.get("state") != "open":
            continue
        if s["host"] == f"host:{lab['host']}" and s["protocol"] == lab["protocol"] and s["port"] in expected_ports:
            seen.add(s["port"])
        else:
            extra.append(str(s["id"]))
    return {
        "schema": SCHEMA,
        "chain_head": at,
        "answer_key": {"sha256": key.sha256, "version": KEY_VERSION},
        "findings": counts,
        "false_positives": {
            "findings": {"count": len(wrong), "ids": sorted(wrong)},
            "ports": {"count": len(extra), "ids": sorted(extra)},
        },
        "coverage": {
            "open_services": {"found": len(seen), "expected": len(expected_ports)},
            "zap_rules": {"found": len(raised & set(expected_rules)), "expected": len(expected_rules)},
        },
        "note": NOTE,
    }


def compute(engagement: str, key: Key, at: int, renderer: str = report.RENDERER) -> dict[str, Any]:
    """The metrics of `engagement` at audit chain entry `at` against `key`, read from the chain up to that entry and
    no further; the chain is read only.

    The findings are read as `report.sign` reads them for a report `renderer` wrote: under a renderer of
    `report.DROPS_FINAL` a verifier's drop stays final when a later scan reports the finding again, and under any other,
    `report.RENDERER` by default, that scan reopens it as a candidate."""
    if type(at) is not int:
        raise MetricsError("the metrics are read at one audit chain entry, named by its whole sequence number")
    try:
        head, entries = records.counted(engagement, at)
        found = findings.collect(engagement, at, reopen=renderer not in report.DROPS_FINAL)
        built = graph.build(engagement, upto=at, lanes=None)
    except (records.RecordError, findings.FindingError, GraphError) as exc:
        raise MetricsError(f"the metrics of {engagement} cannot be read at audit chain entry {at}: {exc}") from exc
    # The scorer reads a web finding's ZAP rule id and port against a ZAP answer key; a finding of any other lane has
    # neither, so it is refused by lane here, before score reads any field of it (sarif.WEB_LANE, as knight ci does).
    other = sorted({repr(f.get("lane")) for f in found if f.get("lane") != sarif.WEB_LANE})
    if other:
        raise MetricsError(f"the metrics of {engagement} score only findings of lane {sarif.WEB_LANE!r} against the ZAP answer key, "
                           f"and the engagement holds findings of lane {', '.join(other)}")
    if head is None or built["chain_head"] != head:
        raise MetricsError(f"the findings and the graph of {engagement} were not read at one chain head")
    rejected = {e["data"]["finding"] for e in entries
                if e.get("kind") == REJECTED and isinstance(e.get("data"), dict) and isinstance(e["data"].get("finding"), str)}
    services = [node for node in built["nodes"] if node.get("kind") == "service"]
    return {**score(found, services, key, head, rejected), "engagement": engagement}


def _whole(value: Any) -> None:
    if isinstance(value, dict):
        for v in value.values():
            _whole(v)
    elif isinstance(value, list):
        for v in value:
            _whole(v)
    elif type(value) is not int and not isinstance(value, str):
        raise MetricsError("the metrics hold whole numbers and text only, and a value here is neither")


def render(doc: dict[str, Any]) -> bytes:
    """The canonical bytes of a metrics document: sorted keys, a two-space indent and a trailing newline."""
    _whole(doc)
    return (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("ascii")
