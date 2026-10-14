"""The attack graph: what Knight knows about an engagement, built only from parsed tool output.

The engagement's audit chain is the index. Every finished call in the chain
names its run record and that record's SHA-256, so the graph reads exactly the
records the chain vouches for: a record the chain does not name is never read,
and a record whose bytes no longer match its hash stops the build. Editing a
file under $KNIGHT_HOME therefore cannot add, change or hide a fact.

Node ids are made only from scope target names and numbers (port and
protocol), never from text a target supplied, so an id is safe to show to the
advisor as a reference. Product, version and other tool-reported strings are
attributes: already cleaned and capped by the parser, never parsed again here.

Facts merge in chain order, so a later observation of the same service
replaces the earlier one, and every node and edge keeps the evidence hash of
every observation behind it. The graph's hash covers its nodes and edges, not
the record files or their timestamps, so the same tool output gives the same
hash on any machine (docs/how-knight-decides.md, "The selector").
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from knight import audit, run

VANTAGE = "vantage"
RECORD_NAME = re.compile(r"[A-Za-z0-9_.-]{1,200}\.json")
SERVICE_FIELDS = ("state", "reason", "service", "service_method", "product", "version", "conf", "fingerprint_unmatched", "basis")


class GraphError(Exception):
    """The graph cannot be built from records the audit chain vouches for."""


def _record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
    name = data.get("record")
    if not isinstance(name, str) or not RECORD_NAME.fullmatch(name):
        raise GraphError(f"audit chain names a record that is not a plain file name: {name!r}")
    path = run.knight_home() / "runs" / re.sub(r"[^A-Za-z0-9_.-]", "_", str(data.get("run_id"))) / name
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise GraphError(f"record {name} named in the audit chain is missing") from exc
    if hashlib.sha256(raw).hexdigest() != data.get("record_sha256"):
        raise GraphError(f"record {name} does not match the hash in the audit chain; it was changed after the call")
    body = json.loads(raw)
    call = body.get("call") or {}
    if call.get("engagement") != engagement or call.get("run_id") != data.get("run_id"):
        raise GraphError(f"record {name} belongs to another engagement or run")
    return body


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def build(engagement: str) -> dict[str, Any]:
    """Build the engagement's graph. Raises GraphError rather than build from records it cannot trust."""
    path = audit.chain_path(engagement)
    if not path.exists():
        raise GraphError(f"no audit chain for {engagement!r}")
    try:
        audit.verify(path)
    except audit.AuditError as exc:
        raise GraphError(f"audit chain for {engagement!r} is broken: {exc}") from exc

    hosts: dict[str, dict[str, Any]] = {}
    services: dict[str, dict[str, Any]] = {}
    sources: list[str] = []
    for entry in audit.read(engagement):
        data = entry["data"]
        if entry["kind"] != "call" or data.get("status") != "done":
            continue
        body = _record(engagement, data)
        assets = body.get("assets")
        if not assets:
            continue
        evidence = body.get("evidence_sha256")
        if not isinstance(evidence, str) or not re.fullmatch(r"[0-9a-f]{64}", evidence):
            raise GraphError(f"record {data['record']} has assets but no evidence hash")
        sources.append(data["record_sha256"])
        target = body["call"]["target"]
        for asset in assets:
            if asset.get("target") != target:
                raise GraphError(f"record {data['record']} holds an asset for another target")
            host_id = f"host:{target}"
            host = hosts.setdefault(host_id, {"id": host_id, "kind": "host", "target": target, "addresses": [], "evidence": []})
            if asset["address"] not in host["addresses"]:
                host["addresses"] = sorted([*host["addresses"], asset["address"]])
            if evidence not in host["evidence"]:
                host["evidence"] = sorted([*host["evidence"], evidence])
            service_id = f"service:{target}:{int(asset['port'])}/{asset['protocol']}"
            seen = services.get(service_id, {}).get("evidence", [])
            services[service_id] = {
                "id": service_id,
                "kind": "service",
                "host": host_id,
                "port": int(asset["port"]),
                "protocol": asset["protocol"],
                "address": asset["address"],
                **{k: asset.get(k) for k in SERVICE_FIELDS},
                "evidence": sorted({*seen, evidence}),
            }

    edges = []
    for s in services.values():
        edges.append({"from": s["host"], "to": s["id"], "kind": "exposes", "evidence": s["evidence"]})
        if s["state"] == "open":
            edges.append({"from": VANTAGE, "to": s["id"], "kind": "reaches", "evidence": s["evidence"]})
    nodes = [{"id": VANTAGE, "kind": "vantage"}] if services else []
    nodes += [hosts[k] for k in sorted(hosts)] + [services[k] for k in sorted(services)]
    edges.sort(key=lambda e: (e["from"], e["to"], e["kind"]))
    facts = {"nodes": nodes, "edges": edges}
    return {
        "engagement": engagement,
        "sha256": hashlib.sha256(_canonical(facts)).hexdigest(),
        **facts,
        "sources": sorted(sources),
    }
