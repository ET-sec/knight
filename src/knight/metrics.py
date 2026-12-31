"""Metrics for one engagement at one audit chain head, scored against a lab answer key.

`load_key` reads an answer key such as lab/answer-key.yaml and refuses, in
fixed words that quote nothing the file holds, a field version 1 does not
define, a field it lacks, a value of the wrong type, an empty list, a list
that repeats an item and any version but 1. `score` is pure: it takes the
findings and the graph's service nodes as the chain held them at the head,
the key and the head, and returns a `knight.metrics/3` document. `compute`
is the thin reader in front of it: it reads `findings.collect`, as
`report.sign` reads it for the report renderer it is given, and
`graph.build` at the head it is given, and the chain entries up to it (the
`finding_rejected`, `joust_verdict`, `advisor_call` and `model_pipe_call`
entries), and writes
nothing to the chain. The key is a ZAP answer key, so
`compute` refuses, naming the lane, an engagement that holds a finding of
any lane but web. `render` gives the document's
canonical bytes: JSON with sorted keys, a two-space indent and a trailing
newline, holding whole numbers and text only, and null only as the highest
priority of a Joust count of 0.

Findings are counted as `report.sign` counts the lists it signs: verified is
a finding with status verified that no `finding_rejected` entry that counts
names (`findings.set_aside`);
dropped is one with status dropped, or verified and named by a rejection;
candidates are the rest. One kind of record is left out of all three, where
`report.sign` still lists it: a blind probe no callback confirmed, which is a
request an out-of-band scan sent and never a finding, whatever its status (the
report's own rule, `report._unconfirmed_probe`: not yet judged, left
inconclusive, dropped by a read of the listener, or rejected by the tester).
A probe a callback confirmed is a finding and is counted as one. The key lists
the rules of Zed Attack Proxy (ZAP) baseline alone, so only a finding whose `found_by` names ZAP's baseline
(`SCORED`) is judged against it; a finding other work reported, ZAP's active
scan among them, is counted by status and is neither a false positive nor
coverage. A false positive is a verified or candidate baseline finding whose
rule the key does not list, or whose origin (the target the gate approved and
its port) is not the key's, and an open service the scans report on a host,
port or protocol the key does not list. Coverage
is found over expected, as two whole numbers each, so nothing is divided: a
port the key lists is found when the chain holds an open service on the key's
host and protocol at that port, and a rule is found when any baseline finding,
of any status, carries its rule id.

The document names the chain head it was scored at and the Secure Hash
Algorithm 256 (SHA-256) digest of the key file, so a reader can tell which
chain and which key gave the numbers. It is not signed.

The Joust block counts the newest verdict of each step (`joust.newest`), so a
verdict a later one replaced is not counted: `steps` is how many steps hold
one, and `by_fidelity` gives, for each fidelity the Joust names, the number of
those steps under each status. Statuses are counted per fidelity only, as
section 5 of the report counts them, since one count across fidelities would
add steps whose traffic was made in different ways. `hidden` gives, for each
fidelity apart, the counts those newest verdicts hold that a status alone would
hide, as section 5 of the report says them: the matched alerts another step also
matched (`shared`), and the alerts in a step's window that name no usable
address (`unattributed`) or name its address with another source, or its source
with another destination (`one_address`), each summed with the most severe
priority among them, or None for a sum of 0. A verdict entry up to the
head, a superseded one too, whose status or fidelity is outside
`joust.STATUSES` or `joust.FIDELITIES`, that names no step the Joust judges in
the chain, or whose data `joust.write` would not write, stops the scoring in
fixed words, as section 5 of the report stops the build. The model use block counts the `advisor_call` entries by the
provider and the model each names; a provider or model that is not a short
name of letters, digits and `._:/@+-` stops the scoring in fixed words that
quote neither. Its `model_pipe` block, new in `knight.metrics/3`, counts the
model relay's calls for a tool (the `model_pipe_call` entries,
`modelpipe.CALL`) by the provider, model and digest each names, sorted; a
provider or model outside the same short name, or a digest that is not 64
lowercase hexadecimal characters, stops the scoring in fixed words that quote
none of them. A relay reply entry is never read. The document carries no
cost, token count or advisor evaluation result.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from knight import findings, graph, joust, modelpipe, parse, records, report, sarif
from knight.naming import GraphError

SCHEMA = "knight.metrics/3"
KEY_VERSION = 1
# The chain entry that drops a verified finding, the kind report.sign reads for the same purpose.
REJECTED = findings.REJECTED
NOTE = ("Every number here is counted from the tool output the audit chain recorded up to the head named here, "
        "scored against the answer key named by its SHA-256; the key is pinned to recorded output.")
PORTS = range(1, 65536)
# The work whose findings the key judges: it lists ZAP baseline rules alone (`zap_baseline`), so a finding other work
# reported, ZAP's active scan among them, is counted by its status and judged against no key row.
SCORED = ("zap", "baseline")


# The counts beside a verdict's status the Joust block sums under `hidden`, each a count with its highest priority
# (joust._counted); `shared` is a whole number beside them.
HIDDEN = ("unattributed", "one_address")
# A provider or model name the model use block carries: operator-configured text, so only these characters.
NAME = re.compile(r"[A-Za-z0-9._:/@+-]{1,128}")
# The digest of a model the relay called, as the harness config pins it: 64 lowercase hexadecimal characters.
DIGEST = re.compile(r"[0-9a-f]{64}")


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


def _joust(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The Joust block: the newest verdict of each step among `entries`, counted under each status for each fidelity.

    Every verdict entry among `entries` is read first, a superseded one too, as section 5 of the report reads them
    (`report._verdict`): one whose status or fidelity is outside the Joust's closed sets, one that names no step the
    Joust judges in this chain (`joust.steps`: an abandoned or refused call, or an entry that is no call), and one whose
    data `joust.write` would not write (`report._written`, which asks `joust._data`) each stop the scoring in fixed
    words, so the metrics never count a step the report would not render."""
    judged = {step["call_entry"] for step in joust.steps(entries)[0]}
    for e in entries:
        if e.get("kind") != joust.VERDICT:
            continue
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        if data.get("status") not in joust.STATUSES or data.get("fidelity") not in joust.FIDELITIES:
            raise MetricsError("a Joust verdict holds a status or a fidelity the Joust does not write")
        if type(data.get("call_entry")) is not int or data["call_entry"] not in judged or not report._written(data):
            raise MetricsError("a Joust verdict names no step the Joust judges in this chain, or holds data the Joust does not write")
    newest = joust.newest(entries)
    by_fidelity = {fidelity: dict.fromkeys(joust.STATUSES, 0) for fidelity in joust.FIDELITIES}
    hidden = {fidelity: {"shared": 0, "unattributed": [], "one_address": []} for fidelity in joust.FIDELITIES}
    for e in newest:
        data = e["data"]
        by_fidelity[data["fidelity"]][data["status"]] += 1
        # The counts a status alone would hide, in the shape joust._data holds them to (report._written above).
        held = hidden[data["fidelity"]]
        held["shared"] += data["shared"]
        for key in HIDDEN:
            if data[key]["count"]:
                held[key].append((data[key]["count"], data[key]["highest_priority"]))
    return {"steps": len(newest), "by_fidelity": by_fidelity, "hidden": {fidelity: {
        "shared": held["shared"],
        **{key: {"count": sum(count for count, _priority in held[key]),
                 "highest_priority": min((priority for _count, priority in held[key]), key=parse.FALCO_RANK.__getitem__, default=None)}
           for key in HIDDEN}} for fidelity, held in hidden.items()}}


def _model_use(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """The model use block: the `advisor_call` entries among `entries`, counted by the provider and model each names,
    and in `model_pipe` the model relay's `model_pipe_call` entries, counted by the provider, model and digest each
    names."""
    calls: dict[tuple[str, str], int] = {}
    relayed: dict[tuple[str, str, str], int] = {}
    for e in entries:
        data = e.get("data") if isinstance(e.get("data"), dict) else {}
        if e.get("kind") == report.ADVISOR_CALL:
            provider, model = data.get("provider"), data.get("model")
            if not all(isinstance(name, str) and NAME.fullmatch(name) for name in (provider, model)):
                raise MetricsError("an advisor call entry names a provider or a model that is not a short name of letters, digits and ._:/@+-")
            calls[(provider, model)] = calls.get((provider, model), 0) + 1
        elif e.get("kind") == modelpipe.CALL:
            provider, model, digest = data.get("provider"), data.get("model"), data.get("digest")
            if not (all(isinstance(name, str) and NAME.fullmatch(name) for name in (provider, model))
                    and isinstance(digest, str) and DIGEST.fullmatch(digest)):
                raise MetricsError("a model relay call entry names a provider, a model or a digest out of shape: a provider and a model are "
                                   "short names of letters, digits and ._:/@+-, and a digest is 64 lowercase hexadecimal characters")
            relayed[(provider, model, digest)] = relayed.get((provider, model, digest), 0) + 1
    return {"advisor_calls": sum(calls.values()),
            "models": [{"provider": provider, "model": model, "calls": n} for (provider, model), n in sorted(calls.items())],
            "model_pipe": {"calls": sum(relayed.values()),
                           "models": [{"provider": provider, "model": model, "digest": digest, "calls": n}
                                      for (provider, model, digest), n in sorted(relayed.items())]}}


def score(found: Iterable[dict[str, Any]], services: Iterable[dict[str, Any]], key: Key, head: dict[str, Any],
          rejected: Iterable[str] = (), entries: Iterable[dict[str, Any]] = ()) -> dict[str, Any]:
    """The `knight.metrics/3` document for the findings `found` and the graph's service nodes `services`, as the chain
    held them at `head`, against `key`; `rejected` holds the ids the `finding_rejected` entries up to `head` name, and
    `entries` the chain's entries up to `head`, read for the Joust's verdicts, the advisor calls and the model relay's calls."""
    read = list(entries)
    at = _head(head)
    named = set(rejected)
    lab = key.data["lab"]
    expected_ports = list(key.data["ports"]["open"])
    expected_rules = [rule["id"] for rule in key.data["zap_baseline"]["rules"]]
    counts = {"verified": 0, "dropped": 0, "candidate": 0}
    wrong: list[str] = []
    raised: set[int] = set()
    for f in found:
        # A blind probe no callback confirmed is a request a scan sent, never a finding: it is counted
        # under no status, as the report lists it in no section. One a callback confirmed is counted as any finding is.
        try:
            if report._unconfirmed_probe(f):
                continue
        except (report.ReportError, KeyError, TypeError, AttributeError) as exc:
            raise MetricsError("a finding cannot be read as a blind probe or as none, so it is not counted") from exc
        status, fid = f.get("status"), str(f["id"])
        # Only a ZAP finding names a ZAP rule; one judged on its own call's record is counted and scored against none.
        rule = f["standards"].get("zap_plugin_id")
        by = f.get("found_by") or {}
        scored = (by.get("tool"), by.get("profile")) == SCORED
        if scored:
            raised.add(rule)
        if status == "dropped" or (status == "verified" and fid in named):
            counts["dropped"] += 1
            continue
        if status not in ("verified", "candidate"):
            raise MetricsError("a finding holds a status the scorer does not know")
        counts[status] += 1
        if scored and (rule not in expected_rules or (f["target"], f["location"]["port"]) != (lab["host"], lab["port"])):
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
        "joust": _joust(read),
        "model_use": _model_use(read),
        "note": NOTE,
    }


def compute(engagement: str, key: Key, at: int, renderer: str = report.RENDERER, *, public_key: Path | None = None,
            verified_scope: dict[str, Any] | None = None) -> dict[str, Any]:
    """The metrics of `engagement` at audit chain entry `at` against `key`, read from the chain up to that entry and
    no further; the chain is read only.

    The findings are read as `report.sign` reads them for a report `renderer` wrote: under a renderer of
    `report.DROPS_FINAL` a verifier's drop stays final when a later scan reports the finding again, and under any other,
    `report.RENDERER` by default, that scan reopens it as a candidate. `public_key` is the operator's public key: a
    finding rejection moves a finding only when it verifies with that pair, and with none the metrics are refused when
    the chain holds a rejection (findings.collect_complete)."""
    if type(at) is not int:
        raise MetricsError("the metrics are read at one audit chain entry, named by its whole sequence number")
    try:
        head, entries = records.counted(engagement, at)
        silent = report.unprinted(engagement, renderer, at)
        if silent is not None:
            raise MetricsError(silent)
        silent = report.unprinted(engagement, renderer, at)
        if silent is not None:
            raise MetricsError(silent)
        _now, whole = records.counted(engagement)
        found = findings.collect_complete(engagement, at, reopen=renderer not in report.DROPS_FINAL, ai=renderer not in report.NO_AI, races=renderer not in report.NO_RACES,
                                          public_key=public_key, verified_scope=verified_scope, resettle=renderer not in report.DROP_STANDS,
                                          without=report.left_out(renderer))
        built = graph.build(engagement, upto=at, lanes=None)
    except (records.RecordError, findings.FindingError, GraphError) as exc:
        raise MetricsError(f"the metrics of {engagement} cannot be read at audit chain entry {at}: {exc}") from exc
    # The scorer reads a web finding's ZAP rule id and port against a ZAP answer key; a finding of any other lane has
    # neither, so it is refused by lane here, before score reads any field of it (sarif.WEB_LANE, as knight ci does).
    other = sorted({findings.lane_text(f.get("lane")) for f in found if f.get("lane") != sarif.WEB_LANE})
    if other:
        raise MetricsError(f"the metrics of {engagement} score only findings of lane {sarif.WEB_LANE!r} against the ZAP answer key, "
                           f"and the engagement holds findings of lane {', '.join(other)}")
    if head is None or built["chain_head"] != head:
        raise MetricsError(f"the findings and the graph of {engagement} were not read at one chain head")
    # A rejection that hides nothing takes no verified finding out of the count (findings.set_aside).
    aside = findings.set_aside(whole, public_key, verified_scope, findings.newer_kind(found))
    rejected = {f["id"] for f in found if findings.standing_no(f, entries, aside) is not None}
    services = [node for node in built["nodes"] if node.get("kind") == "service"]
    return {**score(found, services, key, head, rejected, entries), "engagement": engagement}


def _whole(value: Any) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            # The one null a document holds: the highest priority of a Joust count of 0, as joust._counted gives it.
            if not (k == "highest_priority" and v is None):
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
