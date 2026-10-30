"""Address facts the harness shares (decisions 0016 and 0023).

One home for what the run loop, the owner's proof and the screen of a target
name's answers each need to know about an address:

- its one spelling (`canonical`): RFC 5952 for IPv6, and an IPv4-mapped
  address as its IPv4 address, the way the gate's network functions read it;
- the IPv4 address an IPv6 address carries (`carried_ipv4`, one address, for
  comparing a parsed record with the approved one) and every IPv4 address it
  carries or may carry (`embedded_ipv4`, for matching exclusions and decoys);
- the addresses no target off the lab can be (`never_kind`), and the private
  and special-use rows an answer needs a scope range inside (`special_row`).

The lists copy the gate's own in policy/gate.rego: CARRYING is its
`translated_ranges`, ATTEST_ONLY its `attest_only_ranges`, and NON_GLOBAL_V4
and NON_GLOBAL_V6 its `special_ranges`.
tests/test_authorize.py holds each copy equal to the gate's, so the harness
and the gate never read an address two ways.

Acronyms: Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), Request
for Comments (RFC), Network Address Translation from IPv6 to IPv4 (NAT64),
Intra-Site Automatic Tunnel Addressing Protocol (ISATAP), AS112 (the anycast
servers for reverse lookups of private addresses, RFC 7534).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


class AddressError(Exception):
    """An address Knight will not read, such as one carrying an IPv6 zone."""


def _nets(*texts: str) -> tuple[Network, ...]:
    return tuple(ipaddress.ip_network(t) for t in texts)


# IPv6 forms that carry an IPv4 address, exactly the gate's translated_ranges: NAT64, the local NAT64 prefix, 6to4,
# Teredo and IPv4-compatible. The gate refuses each as a target and as a resolved address.
CARRYING = _nets("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96")
# The only ranges an attestation may prove on the operator's word alone, exactly the gate's attest_only_ranges: no
# registry holds their owners, and none of them is routed on the internet. 100.64.0.0/10 is carrier shared space
# (RFC 6598). A public address needs proof tied to it (decision 0014, OQ2).
ATTEST_ONLY = _nets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")
# The gate's carve-out from them: the unspecified and loopback addresses carry no IPv4 address.
CARVE_OUT = ipaddress.ip_network("::/127")
MAPPED = ipaddress.ip_network("::ffff:0:0/96")
_COMPATIBLE = ipaddress.ip_network("::/96")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# ISATAP's interface identifiers (RFC 5214 section 6.1), 0000:5efe and 0200:5efe, each followed by the IPv4 address.
_ISATAP = (0x00005EFE, 0x02005EFE)
# The prefix lengths RFC 6052 section 2.2 places an IPv4 address behind with a zero octet at bits 64 to 71; a /96
# prefix puts it in the last 32 bits instead.
_NAT64_LENGTHS = (32, 40, 48, 56, 64)
_LOW32 = 0xFFFFFFFF

# Addresses no target off the lab can be, whatever the scope says (decision 0023 item 9), each with how a refusal
# names it. A zone that answers with one points the scan at the operator's machine, a cloud's metadata service or
# shared infrastructure, never at a client's host.
NEVER_V4: tuple[tuple[Network, str], ...] = tuple((ipaddress.ip_network(n), kind) for n, kind in (
    ("0.0.0.0/8", "this network"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"),
    ("224.0.0.0/3", "multicast or reserved"),
    ("100.100.100.200/32", "a cloud metadata address"),  # Alibaba Cloud's metadata service
    ("168.63.129.16/32", "a cloud metadata address"),    # Azure's host address, nobody's host; gitleaks:allow
    ("192.168.65.0/24", "Docker Desktop's host network"),
    ("192.31.196.0/24", "AS112 anycast"),
    ("192.175.48.0/24", "AS112 anycast"),
    ("192.88.99.0/24", "the 6to4 relay anycast"),
))
NEVER_V6: tuple[tuple[Network, str], ...] = tuple((ipaddress.ip_network(n), kind) for n, kind in (
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("fe80::/10", "link-local"),
    ("fec0::/10", "site-local"),
    ("ff00::/8", "multicast"),
    ("fd00:ec2::/32", "a cloud metadata address"),           # AWS: instance metadata ::254, DNS ::253, time ::123, EKS Pod Identity ::23
    ("fd20:ce::254/128", "a cloud metadata address"),        # Google Cloud's metadata service
    ("fd00:c1::a9fe:a9fe/128", "a cloud metadata address"),  # Oracle Cloud's metadata service, as cloud-init reads it
    ("fd00:a9fe:a9fe::1/128", "a cloud metadata address"),   # Akamai (Linode) metadata
    ("fd00:42::42/128", "a cloud metadata address"),         # Scaleway's metadata service, as cloud-init reads it
    ("2620:4f:8000::/48", "AS112 anycast"),
    ("2001:4:112::/48", "AS112 anycast"),
))

# The gate's special_ranges, IPv4 rows then IPv6 rows: private, special-use and documentation blocks. Python's
# is_global is not used, since on Python 3.12 it calls 192.0.0.9 global.
NON_GLOBAL_V4 = _nets(
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
)
NON_GLOBAL_V6 = _nets(
    "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32",
    "2002::/16", "2620:4f:8000::/48", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
)
# Global unicast IPv6 (RFC 4291). The gate counts every address outside it as not global too; here such an address
# reads as the reserved block around it, so a scope range must sit inside that block to cover it.
UNICAST_V6 = ipaddress.ip_network("2000::/3")
_RESERVED_V6 = _nets("::/3", "4000::/2", "8000::/1")


def _ip(value: Any) -> Address | None:
    try:
        return ipaddress.ip_address(str(value))
    except ValueError:
        return None


def canonical(value: str) -> str:
    """An IP address in its one spelling, lower case, an IPv4-mapped address as its IPv4 address; any other text unchanged.

    The rule of graph._ip, which the gate's range check shares. A zone is free text, so an address carrying one raises
    AddressError instead of reaching a record or a guard.
    """
    ip = _ip(value)
    if ip is None:
        return value
    if getattr(ip, "scope_id", None):
        raise AddressError(f"address {value!r} carries an IPv6 zone, which is free text; refused")
    mapped = getattr(ip, "ipv4_mapped", None)
    return str(mapped or ip)


def carried_ipv4(value: Any) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 address carries (IPv4-mapped, NAT64, 6to4, Teredo, IPv4-compatible), or None.

    The gate refuses every one of these forms except IPv4-mapped; this reading lets a check compare them.
    The local NAT64 prefix is read as a /96, its common use.
    """
    ip = _ip(value)
    if ip is None or ip.version == 4:
        return None
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]
    if any(ip in net for net in CARRYING) and int(ip) > 1:
        return ipaddress.IPv4Address(int(ip) & _LOW32)
    return None


@dataclass
class Embedded:
    """The IPv4 addresses one IPv6 address carries, as dotted text sorted by value.

    `exact`: its form says so (IPv4-mapped, IPv4-compatible, NAT64 under 64:ff9b::/96, 6to4, both Teredo addresses,
    ISATAP). `possible`: a NAT64 prefix of a length the answer does not say could put one there, or the last four groups
    read as decimal spell one (::192:0:2:66, _decimal_groups), so each is matched only against single addresses, never
    against a range.
    """

    exact: list[str] = field(default_factory=list)
    possible: list[str] = field(default_factory=list)


def _rfc6052(n: int, length: int) -> ipaddress.IPv4Address:
    """The IPv4 address behind a NAT64 prefix of `length` bits (RFC 6052 section 2.2): its first part fills the bits
    from the prefix to bit 63, and the rest follows the zero octet at bits 64 to 71."""
    head = 64 - length
    tail = 32 - head
    first = (n >> 64) & ((1 << head) - 1)
    rest = (n >> (56 - tail)) & ((1 << tail) - 1)
    return ipaddress.IPv4Address((first << tail) | rest)


def _decimal_groups(n: int) -> ipaddress.IPv4Address | None:
    """An IPv4 address written into the last four groups as if they were decimal (::192:0:2:66), or None."""
    groups = [format((n >> shift) & 0xFFFF, "x") for shift in (48, 32, 16, 0)]
    if all(g.isdigit() and int(g) <= 255 for g in groups):
        return ipaddress.IPv4Address(".".join(str(int(g)) for g in groups))
    return None


def embedded_ipv4(value: Any) -> Embedded:
    """Every IPv4 address an IPv6 address carries, exactly or possibly; nothing for IPv4, `::`, `::1` or text that is no address."""
    ip = _ip(value)
    if ip is None or ip.version == 4 or ip in CARVE_OUT:
        return Embedded()
    n = int(ip)
    low = ipaddress.IPv4Address(n & _LOW32)
    exact: set[ipaddress.IPv4Address] = set()
    if ip.ipv4_mapped:
        exact.add(ip.ipv4_mapped)
    if ip in _COMPATIBLE or ip in _NAT64 or ((n >> 32) & _LOW32) in _ISATAP:
        exact.add(low)
    if ip.sixtofour:
        exact.add(ip.sixtofour)
    if ip.teredo:
        exact.update(ip.teredo)
    possible = {low}
    if ((n >> 56) & 0xFF) == 0:
        possible.update(_rfc6052(n, length) for length in _NAT64_LENGTHS)
    decimal = _decimal_groups(n)
    if decimal is not None:
        possible.add(decimal)
    # A position that reads 0.0.0.0 carries nothing, and an exact address is not guessed at again.
    possible -= exact | {ipaddress.IPv4Address(0)}
    return Embedded([str(a) for a in sorted(exact)], [str(a) for a in sorted(possible)])


def never_kind(value: Any) -> str | None:
    """What an address no target off the lab can be is (loopback, a cloud metadata address and so on), or None."""
    ip = _ip(value)
    if ip is None:
        return None
    for net, kind in NEVER_V4 if ip.version == 4 else NEVER_V6:
        if ip in net:
            return kind
    return None


def special_row(value: Any) -> Network | None:
    """The private or special-use row an address sits in, the most specific when rows nest, or None for a global address.

    An IPv6 address outside 2000::/3 that no row lists reads as the reserved block it sits in.
    """
    ip = _ip(value)
    if ip is None:
        return None
    rows = NON_GLOBAL_V4 if ip.version == 4 else NON_GLOBAL_V6 + (() if ip in UNICAST_V6 else _RESERVED_V6)
    holding = [r for r in rows if ip in r]
    return max(holding, key=lambda r: r.prefixlen) if holding else None
