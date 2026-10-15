"""The attack graph: what Knight knows about an engagement, built only from parsed tool output.

The engagement's audit chain is the index. The chain is read once and
verified, and every finished call in it names its run record and that
record's SHA-256. The graph reads exactly the records the chain vouches for:
a record the chain does not name is never read, and a record whose bytes no
longer match its hash, whose shape is wrong, or whose evidence file no longer
matches its hash stops the build. Editing or planting a run record alone
therefore cannot add, change or hide a fact. Someone who can also rewrite or
truncate the chain can, until the chain head is anchored outside the machine
(docs/threat-model.md 4.7, Gap).

Node IDs are made only from the call's target as the gate approved it, in the
gate's canonical form (ASCII only), a canonical IP address (no IPv6 zone), the
port number and a protocol from a fixed set, never from free text a target
supplied, so no target can shape an ID. The advisor sees `asset#N` references
that map to these IDs. Product, version and other tool-reported strings are
attributes: already cleaned and capped by the parser, never parsed again here.

Facts merge in chain order, so a later observation of the same service on the
same address replaces the earlier one, and every host, service and edge keeps
the evidence hash of every observation behind it. Two hashes come out:
`sha256` covers the facts and their evidence hashes, and is what the
selector records as one of its inputs; `facts_sha256` leaves the evidence
hashes out, so the same facts give the same hash even when two scans differ
only in timestamps.

The graph also lists the jobs already done: the lane, tool, canonical target
and inputs of every finished call the chain vouches for, whether or not it
found anything. The selector reads this list so a scan that found nothing is
not proposed again. `done_sha256` covers it, apart from the facts hashes.
Neither covers record files, run IDs or $KNIGHT_HOME, so both are the same
on any machine (docs/how-knight-decides.md, "The selector").
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any

from knight import audit, run

VANTAGE = "vantage"
RECORD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\.json")
RUN_ID = re.compile(r"[A-Za-z0-9_.-]{1,128}")
SHA256 = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[a-z0-9_-]{1,64}")
PROTOCOLS = ("tcp", "udp", "sctp")
SERVICE_FIELDS = ("state", "reason", "service", "service_method", "product", "version", "conf", "fingerprint_unmatched", "basis")


class GraphError(Exception):
    """The graph cannot be built from records the audit chain vouches for."""


def _ip(value: str) -> str | None:
    """A canonical IP address, IPv4-mapped IPv6 unmapped the way the gate's range check does; None if not an IP."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if getattr(ip, "scope_id", None):
        raise GraphError(f"address {value!r} carries an IPv6 zone, which is free text; refused")
    mapped = getattr(ip, "ipv4_mapped", None)
    return (mapped or ip).compressed


def canonical_target(target: str) -> str:
    """The gate's spelling of a target: lower case, one trailing dot removed, IP addresses canonical.

    Names must be ASCII. Python and the gate lower-case some non-ASCII letters
    differently, so a non-ASCII name could make two nodes for one host.
    """
    if not target.isascii():
        raise GraphError(f"target {target!r} is not ASCII; refused")
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    return _ip(name) or name


def _address(value: Any, name: str) -> str:
    ip = _ip(value) if isinstance(value, str) else None
    if ip is None:
        raise GraphError(f"record {name} holds an address that is not an IP address")
    return ip


def _record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
    name = data.get("record")
    if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
        raise GraphError(f"audit chain names a record that is not a plain file name: {name!r}")
    run_id = data.get("run_id")
    if not isinstance(run_id, str) or not RUN_ID.fullmatch(run_id) or run_id in (".", ".."):
        raise GraphError(f"audit chain names a run id that cannot name a directory: {run_id!r}")
    path = run.knight_home() / "runs" / run_id / name
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GraphError(f"record {name} named in the audit chain is missing") from exc
    if hashlib.sha256(raw).hexdigest() != data.get("record_sha256"):
        raise GraphError(f"record {name} does not match the hash in the audit chain; it was changed after the call")
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise GraphError(f"record {name} is not a JSON document") from exc
    call = body.get("call") if isinstance(body, dict) else None
    if not isinstance(call, dict) or not isinstance(call.get("target"), str):
        raise GraphError(f"record {name} has no call with a target")
    if call.get("engagement") != engagement or call.get("run_id") != run_id:
        raise GraphError(f"record {name} belongs to another engagement or run")
    if call["target"] != data.get("target") or body.get("evidence_sha256") != data.get("evidence_sha256"):
        raise GraphError(f"record {name} does not match its audit chain entry")
    return body


def _evidence(digest: Any, name: str) -> str:
    if not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise GraphError(f"record {name} has assets but no evidence hash")
    try:
        data = (run.knight_home() / "evidence" / digest).read_bytes()
    except OSError as exc:
        raise GraphError(f"evidence {digest} cited by record {name} is missing") from exc
    if hashlib.sha256(data).hexdigest() != digest:
        raise GraphError(f"evidence {digest} cited by record {name} no longer matches its hash")
    return digest


def _asset(asset: Any, name: str) -> tuple[str, int, str]:
    if not isinstance(asset, dict):
        raise GraphError(f"record {name} holds an asset that is not a mapping")
    port, protocol = asset.get("port"), asset.get("protocol")
    if type(port) is not int or not 0 <= port <= 65535 or protocol not in PROTOCOLS:
        raise GraphError(f"record {name} holds an asset without a valid port and protocol")
    return _address(asset.get("address"), name), port, protocol


def _done_job(call: dict[str, Any], name: str) -> dict[str, Any]:
    """The job a finished call did: lane, tool, canonical target and inputs, nothing a target wrote."""
    lane, tool, inputs = call.get("lane"), call.get("tool"), call.get("inputs") or {}
    if not isinstance(lane, str) or not NAME.fullmatch(lane) or not isinstance(tool, str) or not NAME.fullmatch(tool):
        raise GraphError(f"record {name} names a lane or tool that is not a plain name")
    # Profiles type their inputs: a crawl's port and page budget are whole numbers, a port profile is text.
    # A port list is a list of whole numbers.
    if not isinstance(inputs, dict) or not all(isinstance(k, str) and (isinstance(v, str) or type(v) is int or (isinstance(v, list) and all(type(p) is int for p in v))) for k, v in inputs.items()):
        raise GraphError(f"record {name} holds inputs that are not plain text, whole numbers or lists of them")
    return {"lane": lane, "tool": tool, "target": canonical_target(call["target"]), "inputs": dict(sorted(inputs.items()))}


def _hash(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def build(engagement: str, upto: int | None = None) -> dict[str, Any]:
    """Build the engagement's graph. Raises GraphError rather than build from records it cannot trust.

    With `upto`, only chain entries up to and including that sequence number
    count, so a plan can be checked against the chain as it stood when the
    plan was made. `chain_head` names the last entry counted.
    """
    try:
        text = audit.read_text(engagement)
    except (OSError, UnicodeDecodeError) as exc:
        raise GraphError(f"audit chain for {engagement!r} cannot be read: {exc}") from exc
    if text is None:
        raise GraphError(f"no audit chain for {engagement!r}")
    try:
        entries = audit.verified_entries(text)
    except audit.AuditError as exc:
        raise GraphError(f"audit chain for {engagement!r} is broken: {exc}") from exc
    if upto is not None:
        if type(upto) is not int or not 0 <= upto < len(entries):
            raise GraphError(f"audit chain for {engagement!r} has no entry {upto!r}")
        entries = entries[: upto + 1]
    head = {"seq": entries[-1]["seq"], "hash": entries[-1]["hash"]} if entries else None

    hosts: dict[str, dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    sources: list[str] = []
    done: dict[str, dict[str, Any]] = {}
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") != "call" or not isinstance(data, dict) or data.get("status") != "done":
            continue
        body = _record(engagement, data)
        name = data["record"]
        job = _done_job(body["call"], name)
        done[_hash(job)] = job
        assets = body.get("assets")
        if assets is None:
            continue
        if not isinstance(assets, list):
            raise GraphError(f"record {name} holds assets that are not a list")
        if not assets:
            continue
        evidence = _evidence(body.get("evidence_sha256"), name)
        sources.append(data["record_sha256"])
        target = canonical_target(body["call"]["target"])
        approved = body["call"].get("resolved_address")
        for asset in assets:
            address, port, protocol = _asset(asset, name)
            # A fact is about the one address the gate approved for this call; an address the output names counts for nothing.
            if not isinstance(approved, str) or _ip(approved) != address:
                raise GraphError(f"record {name} holds an asset for {address}, an address the gate did not approve for this call")
            if not isinstance(asset.get("target"), str) or canonical_target(asset["target"]) != target:
                raise GraphError(f"record {name} holds an asset for another target")
            host_id = f"host:{target}"
            host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
            host["addresses"] = sorted({*host["addresses"], address})
            host["evidence"] = sorted({*host["evidence"], evidence})
            service_id = f"service:{target}@{address}:{port}/{protocol}"
            old = services.get(service_id, {})
            # A record says only what its tool saw: a field it leaves out keeps what an earlier tool recorded,
            # so a port scan that finds the door open again never erases the service nmap identified there.
            # When the port's state changed, what was said about the old state no longer holds: nothing carries over.
            same = asset.get("state", old.get("state")) == old.get("state")
            fields = {k: asset[k] if k in asset else (old.get(k) if same else None) for k in SERVICE_FIELDS}
            if same and isinstance(old.get("basis"), dict) and isinstance(asset.get("basis"), dict):
                fields["basis"] = {**old["basis"], **asset["basis"]}
            services[service_id] = {
                "id": service_id,
                "kind": "service",
                "host": host_id,
                "address": address,
                "port": port,
                "protocol": protocol,
                **fields,
                "evidence": sorted({*old.get("evidence", []), evidence}),
            }

    ordered = sorted(services.values(), key=lambda s: (s["host"], s["address"], s["protocol"], s["port"]))
    edges = []
    for s in ordered:
        edges.append({"from": s["host"], "to": s["id"], "kind": "exposes", "evidence": s["evidence"]})
        if s["state"] == "open":
            edges.append({"from": VANTAGE, "to": s["id"], "kind": "reaches", "evidence": s["evidence"]})
    nodes = ([{"id": VANTAGE, "kind": "vantage"}] if services else []) + [hosts[k] for k in sorted(hosts)] + ordered
    facts = {"nodes": nodes, "edges": edges}
    bare = {k: [{f: v for f, v in item.items() if f != "evidence"} for item in items] for k, items in facts.items()}
    done_jobs = [done[k] for k in sorted(done, key=lambda k: (done[k]["target"], done[k]["lane"], done[k]["tool"], k))]
    return {
        "engagement": engagement,
        "sha256": _hash(facts),
        "facts_sha256": _hash(bare),
        "done_sha256": _hash(done_jobs),
        **facts,
        "done": done_jobs,
        "sources": sorted(sources),
        "chain_head": head,
    }
