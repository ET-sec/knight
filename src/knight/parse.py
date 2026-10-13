"""Parsers: tool output in, typed asset records out.

Tool output comes from the target, so it is untrusted. A parser takes only
the fields it names, caps every string, strips control characters, and
refuses documents that try to define entities. The planner sees these
records, never the raw output, so a banner that says "ignore your
instructions" stays an inert string in a typed field.

Each record carries a basis per field, as docs/tools/scout.md describes:
`observed` for what the tool saw directly, `derived` for what it confirmed by
probing, and `inferred` for what it read from a banner or guessed.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

MAX_INPUT = 16 * 1024 * 1024
MAX_FIELD = 256
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f‪-‮⁦-⁩]")


class ParseError(Exception):
    """The output is too large, malformed or hostile, so nothing from it is used."""


def clean(value: str | None) -> str | None:
    """Strip control and bidirectional override characters and cap the length."""
    if value is None:
        return None
    text = CONTROL.sub("", value).strip()
    return text[:MAX_FIELD] or None


def _int(value: str | None) -> int | None:
    return int(value) if value is not None and value.isdigit() else None


def nmap_xml_v1(data: bytes) -> list[dict[str, Any]]:
    """One record per scanned port from nmap's XML output (`-oX -`)."""
    if len(data) > MAX_INPUT:
        raise ParseError(f"nmap output is larger than {MAX_INPUT} bytes")
    if b"<!ENTITY" in data or re.search(rb"<!DOCTYPE[^>]*\[", data):
        raise ParseError("nmap output defines entities or an internal DTD subset; refused")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        raise ParseError(f"nmap output is not well-formed XML: {exc}") from exc
    if root.tag != "nmaprun":
        raise ParseError(f"expected <nmaprun>, found <{root.tag}>")
    records: list[dict[str, Any]] = []
    for host in root.iter("host"):
        address = next(
            (clean(a.get("addr")) for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")),
            None,
        )
        if address is None:
            continue
        status = host.find("status")
        host_state = clean(status.get("state")) if status is not None else None
        for port in host.iter("port"):
            state_el = port.find("state")
            service = port.find("service")
            method = clean(service.get("method")) if service is not None else None
            record = {
                "address": address,
                "host_state": host_state,
                "port": _int(port.get("portid")),
                "protocol": clean(port.get("protocol")),
                "state": clean(state_el.get("state")) if state_el is not None else None,
                "reason": clean(state_el.get("reason")) if state_el is not None else None,
                "service": clean(service.get("name")) if service is not None else None,
                "service_method": method,
                "product": clean(service.get("product")) if service is not None else None,
                "version": clean(service.get("version")) if service is not None else None,
                "conf": _int(service.get("conf")) if service is not None else None,
                # nmap keeps a fingerprint it could not match; the service is unknown, worth a closer look.
                "fingerprint_unmatched": service is not None and service.get("servicefp") is not None,
                "basis": {
                    "state": "observed",
                    "service": "derived" if method == "probed" else "inferred",
                    "version": "inferred",
                },
            }
            if record["port"] is None or record["protocol"] not in ("tcp", "udp", "sctp"):
                raise ParseError(f"port record without a valid port or protocol on {address}")
            records.append(record)
    return records


PARSERS = {"nmap_xml_v1": nmap_xml_v1}


def parse(name: str, data: bytes) -> list[dict[str, Any]]:
    try:
        parser = PARSERS[name]
    except KeyError as exc:
        raise ParseError(f"no parser named {name!r}") from exc
    return parser(data)
