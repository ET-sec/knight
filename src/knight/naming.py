"""How Knight spells a target, an address and a crawl's origin: pure functions the graph, the evidence store and the
planner's rules share.

The module imports only the standard library, so a rule set can read it without reading graph.py or records.py, which
change for reasons no rule has. graph.py imports every name here back, and `graph.GraphError` is this module's class, so
each caller and each `except graph.GraphError` reads as before. records.canonical_target delegates to
`canonical_target` here and raises its own RecordError with the same sentence.
"""

from __future__ import annotations

import ipaddress
from typing import Any

# The crawl profile's schemes and the defaults it fills when a call names none (profiles/web/scrapling.fetch.yaml).
SCHEMES = ("http", "https")
WEB_DEFAULTS = {"scheme": "http", "port": 80}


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

    Names must be ASCII, since Python and the gate lower-case some non-ASCII
    letters differently, so a non-ASCII name could make two nodes for one host.
    An IPv4-mapped IPv6 address reads as its IPv4 address, and an IPv6 zone is
    refused, as free text. A refusal is a GraphError.
    """
    if not target.isascii():
        raise GraphError(f"target {target!r} is not ASCII; refused")
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    if getattr(ip, "scope_id", None):
        raise GraphError(f"address {target!r} carries an IPv6 zone, which is free text; refused")
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def origin(inputs: Any) -> tuple[str, int] | None:
    """The scheme and port a crawl's inputs name, with the profile's defaults, or None when they name no origin."""
    inputs = inputs if isinstance(inputs, dict) else {}
    scheme, port = inputs.get("scheme", WEB_DEFAULTS["scheme"]), inputs.get("port", WEB_DEFAULTS["port"])
    if scheme not in SCHEMES or type(port) is not int or not 1 <= port <= 65535:
        return None
    return scheme, port
