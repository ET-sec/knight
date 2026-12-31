"""A test-only reference for the target-lane rules of policy/gate.rego, the OSINT rules and the authority rules the property suite reads, written again in Python.

The property suite checks the gate against this module, so it is written from
the policy text and from the Go functions the policy's builtins call, never
from the gate's answers. Knight's own code never imports it.

The network builtins are Go's: `net.cidr_is_valid` and `net.cidr_contains`
call net.ParseCIDR, net.ParseIP and IPNet.Contains, and those read text with
netip.ParseAddr. Python's ipaddress module reads some text differently (a
netmask after the slash, for one), so the parsing below follows the Go source:
at most four hex digits per IPv6 group, no leading zero in an IPv4 octet, an
embedded IPv4 address only at the end, a `::` that stands for at least one
group, and a decimal prefix that may carry leading zeros. IPNet.Contains reads
an IPv4-mapped network or address as IPv4, so the containment rule does too.

Errors in a builtin leave a Rego expression undefined; here they read as
False, which is what the rule built on them gives.
"""

from __future__ import annotations

import calendar
import ipaddress
import re
import time
from typing import Any

IPV4_RE = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")
IPV6_RE = re.compile(r"[0-9a-f:.]+")
HOSTNAME_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
RFC3339_RE = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")

PRIVATE_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
TRANSLATED_RANGES = ["64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96"]
V4_IN_V6 = bytes(10) + b"\xff\xff"


# --- Go's address parsing -------------------------------------------------------


def _ipv4_fields(s: str) -> bytes | None:
    """netip's parseIPv4Fields: four decimal octets, none above 255, none with a leading zero."""
    fields: list[int] = []
    val = 0
    digits = 0
    for i, c in enumerate(s):
        if "0" <= c <= "9":
            if digits == 1 and val == 0:
                return None
            val = val * 10 + ord(c) - ord("0")
            digits += 1
            if val > 255:
                return None
        elif c == ".":
            if i == 0 or i == len(s) - 1 or s[i - 1] == ".":
                return None
            if len(fields) == 3:
                return None
            fields.append(val)
            val = 0
            digits = 0
        else:
            return None
    if len(fields) < 3:
        return None
    fields.append(val)
    return bytes(fields)


def _ipv6(s: str) -> bytes | None:
    """netip's parseIPv6, for text with no zone: sixteen bytes, or None."""
    ip = bytearray(16)
    ellipsis = -1
    if s.startswith("::"):
        ellipsis = 0
        s = s[2:]
        if not s:
            return bytes(ip)
    i = 0
    while i < 16:
        off = 0
        acc = 0
        while off < len(s):
            c = s[off]
            if "0" <= c <= "9" or "a" <= c <= "f" or "A" <= c <= "F":
                acc = (acc << 4) + int(c, 16)
            else:
                break
            if off > 3 or acc > 0xFFFF:
                return None
            off += 1
        if off == 0:
            return None
        if off < len(s) and s[off] == ".":
            if ellipsis < 0 and i != 12:
                return None
            if i + 4 > 16:
                return None
            v4 = _ipv4_fields(s)
            if v4 is None:
                return None
            ip[i : i + 4] = v4
            s = ""
            i += 4
            break
        ip[i] = acc >> 8
        ip[i + 1] = acc & 0xFF
        i += 2
        s = s[off:]
        if not s:
            break
        if s[0] != ":" or len(s) == 1:
            return None
        s = s[1:]
        if s[0] == ":":
            if ellipsis >= 0:
                return None
            ellipsis = i
            s = s[1:]
            if not s:
                break
    if s:
        return None
    if i < 16:
        if ellipsis < 0:
            return None
        n = 16 - i
        for j in range(i - 1, ellipsis - 1, -1):
            ip[j + n] = ip[j]
        for j in range(ellipsis, ellipsis + n):
            ip[j] = 0
    elif ellipsis >= 0:
        return None
    return bytes(ip)


def parse_addr(s: str) -> tuple[bytes, bool, bool] | None:
    """netip.ParseAddr: (sixteen bytes, is plain IPv4, carries a zone), or None."""
    for c in s:
        if c == ".":
            v4 = _ipv4_fields(s)
            return None if v4 is None else (V4_IN_V6 + v4, True, False)
        if c == ":":
            zone = False
            if "%" in s:
                s, z = s.split("%", 1)
                if not z:
                    return None
                zone = True
            v6 = _ipv6(s)
            return None if v6 is None else (v6, False, zone)
        if c == "%":
            return None
    return None


def _dtoi(s: str) -> int | None:
    n = 0
    i = 0
    while i < len(s) and "0" <= s[i] <= "9":
        n = n * 10 + ord(s[i]) - ord("0")
        if n >= 0xFFFFFF:
            return None
        i += 1
    if i == 0 or i != len(s):
        return None
    return n


def _mask(ip: bytes, mask: bytes) -> bytes:
    """net.IP.Mask for the shapes ParseCIDR builds."""
    if len(mask) == 4 and len(ip) == 16 and ip[:12] == V4_IN_V6:
        ip = ip[12:]
    return bytes(a & b for a, b in zip(ip, mask, strict=True))


def parse_cidr(s: str) -> tuple[bytes, bytes] | None:
    """net.ParseCIDR: the network as (address bytes, mask bytes), four or sixteen of each, or None."""
    addr, slash, prefix = s.partition("/")
    if not slash:
        return None
    parsed = parse_addr(addr)
    if parsed is None or parsed[2]:
        return None
    raw, is4, _ = parsed
    bits = 32 if is4 else 128
    n = _dtoi(prefix)
    if n is None or n > bits:
        return None
    full = (1 << bits) - 1
    mask = (full ^ (full >> n)).to_bytes(bits // 8, "big")
    return _mask(raw, mask), mask


def parse_ip(s: str) -> bytes | None:
    """net.ParseIP: sixteen bytes, or None for text with a zone or no address."""
    parsed = parse_addr(s)
    if parsed is None or parsed[2]:
        return None
    return parsed[0]


def _to4(ip: bytes) -> bytes | None:
    if len(ip) == 4:
        return ip
    if len(ip) == 16 and ip[:12] == V4_IN_V6:
        return ip[12:]
    return None


def _contains(network: tuple[bytes, bytes], ip: bytes) -> bool:
    """net.IPNet.Contains, with networkNumberAndMask."""
    nn: bytes | None = _to4(network[0])
    mask = network[1]
    if nn is None:
        nn = network[0]
        if len(nn) != 16:
            return False
    if len(mask) == 4 and len(nn) != 4:
        return False
    if len(mask) == 16 and len(nn) == 4:
        mask = mask[12:]
    x = _to4(ip)
    if x is not None:
        ip = x
    if len(ip) != len(nn):
        return False
    return all(a & m == b & m for a, b, m in zip(nn, ip, mask, strict=True))


def cidr_is_valid(s: Any) -> bool:
    return isinstance(s, str) and parse_cidr(s) is not None


def cidr_contains(cidr: Any, value: Any) -> bool:
    """net.cidr_contains for a network and one address; anything it cannot read gives False."""
    if not isinstance(cidr, str) or not isinstance(value, str):
        return False
    network = parse_cidr(cidr)
    ip = parse_ip(value)
    if network is None or ip is None:
        return False
    return _contains(network, ip)


def cidr_contains_net(cidr: Any, value: Any) -> bool:
    """net.cidr_contains for a network and an address or a network: OPA reads the second as an address first, and a
    network counts when the first network contains its first and its last address."""
    if not isinstance(cidr, str) or not isinstance(value, str):
        return False
    network = parse_cidr(cidr)
    if network is None:
        return False
    ip = parse_ip(value)
    if ip is not None:
        return _contains(network, ip)
    inner = parse_cidr(value)
    if inner is None:
        return False
    first, mask = inner
    last = bytes(a | (~m & 0xFF) for a, m in zip(first, mask, strict=True))
    return _contains(network, first) and _contains(network, last)


def cidr_intersects(a: Any, b: Any) -> bool:
    """net.cidr_intersects: either network contains the other's first address."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    na, nb = parse_cidr(a), parse_cidr(b)
    if na is None or nb is None:
        return False
    return _contains(na, nb[0]) or _contains(nb, na[0])


# --- the gate's rules ---------------------------------------------------------------


def ascii_text(t: Any) -> bool:
    return isinstance(t, str) and t.isascii()


def canonical(t: Any) -> str | None:
    """The gate's canonical: lower case with one trailing dot removed. None for anything but text."""
    if not isinstance(t, str):
        return None
    low = t.lower()
    return low[:-1] if low.endswith(".") else low


def is_ipv4(t: Any) -> bool:
    return isinstance(t, str) and IPV4_RE.fullmatch(t) is not None and cidr_is_valid(t + "/32")


def is_ipv6(t: Any) -> bool:
    return isinstance(t, str) and ":" in t and IPV6_RE.fullmatch(t) is not None and cidr_is_valid(t + "/128")


def is_ip(t: Any) -> bool:
    return is_ipv4(t) or is_ipv6(t)


def hostname(t: Any) -> bool:
    return isinstance(t, str) and HOSTNAME_RE.fullmatch(t) is not None


def single_host(raw_target: Any) -> bool:
    if not ascii_text(raw_target):
        return False
    t = canonical(raw_target)
    return is_ip(t) or ("/" not in t and hostname(t))


def net_of(e: Any) -> str | None:
    if not isinstance(e, str):
        return None
    if "/" in e and is_ip(e.split("/")[0]):
        return e
    if is_ipv4(e):
        return e + "/32"
    if is_ipv6(e):
        return e + "/128"
    return None


def matches(entry: Any, target: str | None) -> bool:
    """matches(entry) for a call whose canonical target is `target`."""
    if not ascii_text(entry) or target is None:
        return False
    c = canonical(entry)
    if c == target:
        return True
    return is_ip(target) and cidr_contains(net_of(c), target)


def _resolved(scope: dict[str, Any]) -> Any:
    return scope.get("resolved", {})


def _pairs(value: Any) -> list[tuple[Any, Any]]:
    """What `some k, v in value` walks: an object's pairs or an array's indexed items."""
    if isinstance(value, dict):
        return list(value.items())
    if isinstance(value, list):
        return list(enumerate(value))
    return []


def _items(value: Any) -> list[Any]:
    """What `some x in value` walks: an array's items or an object's values."""
    return [v for _, v in _pairs(value)]


def matches_entry_or_address(entry: Any, target: str | None, scope: dict[str, Any]) -> bool:
    if matches(entry, target):
        return True
    ce = canonical(entry)
    if ce is None:
        return False
    for name, addrs in _pairs(_resolved(scope)):
        if canonical(name) == ce and any(matches(a, target) for a in _items(addrs)):
            return True
    return False


def address_in(entry: Any, a: str) -> bool:
    c = canonical(entry)
    if c is None:
        return False
    return c == a or cidr_contains(net_of(c), a)


def address_in_entry_or_resolved(entry: Any, a: str | None, scope: dict[str, Any]) -> bool:
    if a is None:
        return False
    if address_in(entry, a):
        return True
    ce = canonical(entry)
    if ce is None:
        return False
    for name, addrs in _pairs(_resolved(scope)):
        if canonical(name) == ce and any(address_in(x, a) for x in _items(addrs)):
            return True
    return False


def target_of(call: dict[str, Any]) -> str | None:
    return canonical(call.get("target"))


def target_in_scope(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    t = target_of(call)
    return any(matches(e, t) for e in _items(scope.get("targets")))


def target_excluded(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    t = target_of(call)
    return any(matches_entry_or_address(e, t, scope) for e in _items(scope.get("excluded")))


def target_is_decoy(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    t = target_of(call)
    return any(matches_entry_or_address(e, t, scope) for e in _items(scope.get("flagged_decoys")))


def resolved_address(call: dict[str, Any]) -> str | None:
    raw = call.get("resolved_address")
    if not isinstance(raw, str):
        return None
    a = canonical(raw)
    return a if is_ip(a) else None


def address_excluded(scope: dict[str, Any], a: str | None) -> bool:
    return any(address_in_entry_or_resolved(e, a, scope) for e in _items(scope.get("excluded")))


def address_is_decoy(scope: dict[str, Any], a: str | None) -> bool:
    return any(address_in_entry_or_resolved(e, a, scope) for e in _items(scope.get("flagged_decoys")))


def valid_entry(e: Any) -> bool:
    if not ascii_text(e):
        return False
    c = canonical(e)
    if hostname(c) and re.fullmatch(r"[0-9.]+", c) is None:
        return True
    return is_ip(c.split("/")[0]) and cidr_is_valid(net_of(c))


def scope_lists_sound(scope: dict[str, Any]) -> bool:
    excluded, decoys = scope.get("excluded"), scope.get("flagged_decoys")
    if not isinstance(excluded, list) or not isinstance(decoys, list):
        return False
    if not all(valid_entry(e) for e in excluded + decoys):
        return False
    resolved = scope.get("resolved", {})
    if not isinstance(resolved, dict):
        return False
    for addrs in resolved.values():
        if not isinstance(addrs, list):
            return False
        for a in addrs:
            if not valid_entry(a) or not is_ip(canonical(a).split("/")[0]):
                return False
    return True


def translated(a: Any) -> bool:
    return is_ipv6(a) and any(cidr_contains(r, a) for r in TRANSLATED_RANGES) and not cidr_contains("::/127", a)


def self_owned_address_ok(scope: dict[str, Any], a: str) -> bool:
    auth = scope.get("authorization")
    mode = auth.get("mode") if isinstance(auth, dict) else None
    if mode != "self_owned":
        return True
    return any(cidr_contains(r, a) for r in [*PRIVATE_RANGES, "127.0.0.0/8", "::1/128"])


def rfc3339_ns(value: Any) -> int | None:
    """time.parse_rfc3339_ns for the one spelling the generator writes: whole seconds in UTC."""
    if not isinstance(value, str):
        return None
    m = RFC3339_RE.fullmatch(value)
    if m is None:
        return None
    try:
        parsed = time.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    return calendar.timegm(parsed) * 1_000_000_000


def in_window(scope: dict[str, Any], now_ns: int) -> bool:
    window = scope.get("window")
    if not isinstance(window, dict):
        return False
    start, end = rfc3339_ns(window.get("start")), rfc3339_ns(window.get("end"))
    return start is not None and end is not None and start <= now_ns <= end


def halted(scope: dict[str, Any]) -> bool:
    # Only an explicit boolean false keeps the scope running; 0 is not false in Rego.
    return scope.get("halted") is not False


# --- what the properties read --------------------------------------------------------


def excluded(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The call's target, or the address it will reach, is excluded."""
    return target_excluded(scope, call) or address_excluded(scope, resolved_address(call))


def decoy(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The call's target, or the address it will reach, is a flagged decoy."""
    return target_is_decoy(scope, call) or address_is_decoy(scope, resolved_address(call))


def in_scope(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    return single_host(call.get("target")) and target_in_scope(scope, call)


def address_allowed(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The gate's address_ok: no resolved address given, or one it reads that is not translated,
    excluded or a decoy, that a self_owned scope owns, and that is no uncovered special-use answer."""
    if "resolved_address" not in call:
        return True
    a = resolved_address(call)
    if a is None:
        return False
    return (
        not translated(a)
        and not address_excluded(scope, a)
        and not address_is_decoy(scope, a)
        and self_owned_address_ok(scope, a)
        and uncovered_special_row(scope, call, a) is None
    )


def _mode(scope: dict[str, Any]) -> Any:
    auth = scope.get("authorization")
    return auth.get("mode") if isinstance(auth, dict) else None


def _row_covered(scope: dict[str, Any], r: str, a: str) -> bool:
    for e in _items(scope.get("targets")):
        n = net_of(canonical(e))
        if n is not None and cidr_contains_net(r, n) and cidr_contains_net(n, a):
            return True
    return False


def special_row_v6(a: str) -> str | None:
    """The IPv6 special-use row an IPv6 address sits in, else the reserved block outside global unicast space."""
    for r in SPECIAL_RANGES:
        if ":" in r and cidr_contains(r, a):
            return r
    return next((r for r in RESERVED_V6 if cidr_contains(r, a)), None)


def uncovered_special_row(scope: dict[str, Any], call: dict[str, Any], a: str | None) -> str | None:
    """The private or special-use block a name off the lab resolved into, in internal or letter mode, when no IP
    address or range under the scope's targets lies inside the block and covers the answer; else None. An IPv6
    answer in no row reads as the reserved block around it when it is outside global unicast space."""
    t = target_of(call)
    if a is None or t is None or is_ip(t) or t.endswith(".lab.test") or _mode(scope) not in ("internal", "letter"):
        return None
    if v6_address(a):
        r6 = special_row_v6(a)
        return r6 if r6 is not None and not _row_covered(scope, r6, a) else None
    for r in SPECIAL_RANGES:
        if "." in r and cidr_contains(r, a) and not _row_covered(scope, r, a):
            return r
    return None


def special_answer_ok(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    return uncovered_special_row(scope, call, resolved_address(call)) is None


# --- who may be reached: the never-connect list, internal mode's free ranges and the proof's strength -------------

# never_connect_ranges, attest_only_ranges and the strength lists in policy/gate.rego (decision 0030).
NEVER_CONNECT_RANGES = [
    "0.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "100.100.100.200/32", "168.63.129.16/32",  # gitleaks:allow
    "192.168.65.0/24", "192.31.196.0/24", "192.175.48.0/24", "192.88.99.0/24",
    "::/128", "fe80::/10", "fec0::/10", "ff00::/8", "fd00:ec2::/32", "fd20:ce::254/128", "fd00:c1::a9fe:a9fe/128",
    "fd00:a9fe:a9fe::1/128", "fd00:42::42/128", "2620:4f:8000::/48", "2001:4:112::/48",
]
# The link-local and cloud metadata rows, the only never-connect rows a possible carried member meets (gate.rego
# possible_never_rows).
POSSIBLE_NEVER_ROWS = ("169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32")  # gitleaks:allow
ATTEST_ONLY_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7"]
STRONG_PROOFS = ["validated", "address_bound", "attested_private"]
WEAK_PROOFS = ["validated_legacy", "unsigned", "well_known"]
WEAK_CLASSES = ["recon", "scan"]
ADMIN_MIN_PREFIX = 22
ADMIN_PREFIX_RE = re.compile(r"[1-9][0-9]?")
ADMIN_MIN_PREFIX_V6 = 48
ADMIN_PREFIX_V6_RE = re.compile(r"[1-9][0-9]{1,2}")
ADMIN_SPACE_V6 = ("2000::/3", "fc00::/7")


# mac_never_connect_ranges in policy/gate.rego: the rows that hold when the input's host_platform is darwin.
MAC_NEVER_CONNECT_RANGES = ["192.168.5.0/24"]


def never_connect(a: Any, call: dict[str, Any] | None = None) -> str | None:
    """The never-connect row an address sits in, or None; text that is no address sits in none. A call whose
    host_platform is darwin meets the Mac's rows too."""
    if not is_ip(a):
        return None
    rows = NEVER_CONNECT_RANGES + (MAC_NEVER_CONNECT_RANGES if (call or {}).get("host_platform") == "darwin" else [])
    return next((r for r in rows if cidr_contains(r, a)), None)


def _auth(scope: dict[str, Any]) -> dict[str, Any]:
    auth = scope.get("authorization")
    return auth if isinstance(auth, dict) else {}


def _admin_range_v6(r: str) -> bool:
    """An IPv6 range in its one RFC 5952 spelling with no host bits, a /48 or smaller, in global unicast or unique local space."""
    parts = r.split("/")
    if len(parts) != 2 or not is_ipv6(parts[0]) or ADMIN_PREFIX_V6_RE.fullmatch(parts[1]) is None or int(parts[1]) < ADMIN_MIN_PREFIX_V6:
        return False
    try:
        written = str(ipaddress.IPv6Network(r, strict=False))
    except ValueError:
        return False
    return written == r and any(cidr_contains_net(space, r) for space in ADMIN_SPACE_V6)


def admin_ranges(scope: dict[str, Any]) -> list[str]:
    """The administrator's ranges the gate counts: address/prefix, an IPv4 /22 or smaller or an IPv6 /48 or smaller in
    unicast space, clear of the list and loopback."""
    listed = _auth(scope).get("admin_ranges", [])
    if not isinstance(listed, list):
        return []
    out = []
    for r in listed:
        if not isinstance(r, str):
            continue
        parts = r.split("/")
        v4 = len(parts) == 2 and is_ipv4(parts[0]) and ADMIN_PREFIX_RE.fullmatch(parts[1]) is not None and ADMIN_MIN_PREFIX <= int(parts[1]) <= 32 and cidr_is_valid(r)
        if not v4 and not _admin_range_v6(r):
            continue
        if any(cidr_intersects(n, r) for n in [*NEVER_CONNECT_RANGES, "127.0.0.0/8"]):
            continue
        out.append(r)
    return out


def free_entry(scope: dict[str, Any], e: Any) -> bool:
    """A scope entry wholly inside a private range or an administrator's range."""
    n = net_of(canonical(e))
    return n is not None and any(cidr_contains_net(r, n) for r in [*PRIVATE_RANGES, *admin_ranges(scope)])


def free_address(scope: dict[str, Any], a: Any, call: dict[str, Any] | None = None) -> bool:
    return is_ip(a) and any(cidr_contains(r, a) for r in [*PRIVATE_RANGES, *admin_ranges(scope)]) and never_connect(a, call) is None


def proof_class_ok(p: dict[str, Any], cls: str | None) -> bool:
    """A strong proof opens every class; a weak one, or one with no strength, recon and scan; any other strength nothing."""
    if "strength" not in p:
        return cls in WEAK_CLASSES
    strength = p["strength"]
    if not isinstance(strength, str):
        return False
    return strength in STRONG_PROOFS or (strength in WEAK_PROOFS and cls in WEAK_CLASSES)


def _proof(scope: dict[str, Any], key: str, kind: str) -> dict[str, Any] | None:
    proofs = _auth(scope).get(kind, {})
    p = proofs.get(key) if isinstance(proofs, dict) and isinstance(key, str) else None
    return p if isinstance(p, dict) else None


def _attest_only(n: str | None) -> bool:
    return n is not None and any(cidr_contains_net(r, n) for r in ATTEST_ONLY_RANGES)


def entry_proven(scope: dict[str, Any], e: Any, cls: str | None) -> bool:
    """The scope's proof for the entry holds and its strength opens the call's class."""
    if not ascii_text(e):
        return False
    p = _proof(scope, canonical(e), "domain_proofs")
    if p is None:
        return False
    holds = p.get("verified") is True or (p.get("attested") is True and _attest_only(net_of(canonical(e))))
    return holds and proof_class_ok(p, cls)


def one_port_profile(tools: dict[str, Any], call: dict[str, Any]) -> bool:
    tool = tools.get(call.get("tool")) if isinstance(call.get("tool"), str) else None
    if not isinstance(tool, dict) or tool.get("status") not in ("current", "deprecated"):
        return False
    return call.get("profile") in tool.get("single_port", [])


def address_proven(scope: dict[str, Any], call: dict[str, Any], a: str, cls: str | None, tools: dict[str, Any]) -> bool:
    """The address's own proof, or the served file the harness wrote beside it under `served`, holds for this call and
    its strength opens the call's class."""
    p = _proof(scope, a, "address_proofs")
    if p is None:
        return False
    t = target_of(call)
    for q in (p, p.get("served")):
        if not isinstance(q, dict):
            continue
        bound = q.get("bound") == "address" or (
            q.get("bound") == "host" and call.get("lane") == "web" and one_port_profile(tools, call) and t is not None
            and not is_ip(t) and isinstance(q.get("host"), str) and canonical(q["host"]) == t
            and "port" in q and "egress_port" in call and q["port"] == call["egress_port"]
        )
        holds = (_attest_only(a) and q.get("attested") is True) or (q.get("verified") is True and bound)
        if holds and proof_class_ok(q, cls):
            return True
    return False


def internal_entry_ok(scope: dict[str, Any], call: dict[str, Any], cls: str | None, tools: dict[str, Any]) -> bool:
    """What an internal-mode call needs from its owner: an address target under a free entry or a proven one, and an
    address it reaches that is free, or proven with, for a name, the name's own proof too. A name passes by itself
    until it has an address."""
    t = target_of(call)
    entries = [e for e in _items(scope.get("targets")) if matches(e, t)]
    if is_ip(t) and not any(free_entry(scope, e) or entry_proven(scope, e, cls) for e in entries):
        return False
    if "resolved_address" not in call:
        return True
    a = resolved_address(call)
    if a is None or free_address(scope, a, call):
        return a is not None
    name_ok = is_ip(t) or any(entry_proven(scope, e, cls) for e in entries)
    return address_proven(scope, call, a, cls, tools) and name_ok


def proof_fits_class(scope: dict[str, Any], call: dict[str, Any], cls: str | None, tools: dict[str, Any]) -> bool:
    """In letter mode, and in internal mode outside the free ranges, every proof a call stands on opens its class."""
    mode = _mode(scope)
    t = target_of(call)
    entries = [e for e in _items(scope.get("targets")) if matches(e, t)]
    if mode == "letter" and not any(entry_proven(scope, e, cls) for e in entries):
        return False
    if mode == "internal" and is_ip(t) and not any(free_entry(scope, e) or entry_proven(scope, e, cls) for e in entries):
        return False
    a = resolved_address(call)
    if a is None or (mode == "internal" and free_address(scope, a, call)):
        return True
    return address_proven(scope, call, a, cls, tools)


# --- the OSINT rules the suite reads ---------------------------------------------------

# special_ranges in policy/gate.rego: the IANA special-purpose blocks, multicast and the reserved space above it.
SPECIAL_RANGES = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
    "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3",
    "::/128", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "100:0:0:1::/64", "2001::/23", "2001:db8::/32",
    "2002::/16", "2620:4f:8000::/48", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
]


def osint_call(call: dict[str, Any]) -> bool:
    return call.get("lane") == "osint"


# --- the IPv6 rules --------------------------------------------------------

RESERVED_V6 = ["::/3", "4000::/2", "8000::/1"]
SINGLE_V4_PREFIX_RE = re.compile(r"0*32")
SINGLE_V6_PREFIX_RE = re.compile(r"0*128")
DIGITS_RE = re.compile(r"[0-9]+")
WIDEST_V6_TARGET = 48


def v6_address(a: Any) -> bool:
    """An IPv6 address the IPv6 rules judge: an IPv4-mapped spelling reads as IPv4."""
    return is_ipv6(a) and not cidr_contains("0.0.0.0/0", a)


def v6_named(call: dict[str, Any]) -> list[tuple[str, str]]:
    """The IPv6 target and resolved address of a target-lane call, each with the field of what it carries."""
    if osint_call(call):
        return []
    named = []
    t, a = target_of(call), resolved_address(call)
    if v6_address(t):
        named.append((t, "embedded_ipv4"))
    if v6_address(a):
        named.append((a, "resolved_embedded_ipv4"))
    return named


def ipv6_loopback_ok(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    return not any(_mode(scope) in ("internal", "letter") and cidr_contains("::1/128", a) for a, _ in v6_named(call))


def ipv6_space_ok(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    return not any(
        _mode(scope) in ("internal", "letter") and not any(cidr_contains(r, a) for r in ("2000::/3", "fc00::/7", "::1/128")) for a, _ in v6_named(call)
    )


def carried_typed(e: Any) -> bool:
    if not isinstance(e, dict) or set(e) != {"exact", "possible"}:
        return False
    return all(isinstance(e[k], list) and all(isinstance(m, str) and is_ipv4(m) for m in e[k]) for k in ("exact", "possible"))


def single_address(e: str) -> bool:
    if is_ip(e):
        return True
    p = e.split("/")
    if len(p) != 2:
        return False
    return (is_ipv4(p[0]) and SINGLE_V4_PREFIX_RE.fullmatch(p[1]) is not None) or (is_ipv6(p[0]) and SINGLE_V6_PREFIX_RE.fullmatch(p[1]) is not None)


def single_address_in(entry: Any, m: str) -> bool:
    c = canonical(entry)
    return c is not None and single_address(c) and address_in(entry, m)


def carried_meets(scope: dict[str, Any], entry: Any, exact: bool, m: str) -> bool:
    """An exact member meets an entry as any address does; a possible one only a single address, by itself or resolved."""
    if exact:
        return address_in_entry_or_resolved(entry, m, scope)
    if single_address_in(entry, m):
        return True
    ce = canonical(entry)
    if ce is None:
        return False
    return any(canonical(name) == ce and any(single_address_in(x, m) for x in _items(addrs)) for name, addrs in _pairs(_resolved(scope)))


def carried_ok(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """Every IPv6 address the call names that is not translated has its field, and nothing it carries is excluded, a
    decoy or on the never-connect list, a possible member only in its link-local and cloud metadata rows."""
    for a, field in v6_named(call):
        if translated(a):
            continue
        e = call.get(field)
        if not carried_typed(e):
            return False
        members = [(m, True) for m in e["exact"]] + [(m, False) for m in e["possible"]]
        for m, exact in members:
            listed = _items(scope.get("excluded")) + _items(scope.get("flagged_decoys"))
            if any(carried_meets(scope, x, exact, m) for x in listed):
                return False
            row = never_connect(m, call)
            if row is not None and (exact or row in POSSIBLE_NEVER_ROWS):
                return False
    return True


def ipv6_targets_narrow(scope: dict[str, Any]) -> bool:
    """No scope target is an IPv6 range wider than /48, an IPv4-mapped spelling of one included."""
    for e in _items(scope.get("targets")):
        c = canonical(e)
        if c is None:
            continue
        p = c.split("/")
        if len(p) == 2 and is_ipv6(p[0]) and DIGITS_RE.fullmatch(p[1]) is not None and int(p[1]) < WIDEST_V6_TARGET:
            return False
    return True


DUAL_STACK = [4, 6]


def call_family(call: dict[str, Any]) -> Any:
    """The call's `address_family` when it names one, else 6 for an IPv6 address target and 4 for anything else."""
    if "address_family" in call:
        return call["address_family"]
    return 6 if v6_address(target_of(call)) else 4


def family_known(f: Any) -> bool:
    """The number 4 or 6, as the policy language compares numbers: a bool is not one."""
    return not isinstance(f, bool) and isinstance(f, (int, float)) and f in (4, 6)


def family_of(a: Any) -> int | None:
    if v6_address(a):
        return 6
    return 4 if is_ip(a) else None


def scope_families(scope: dict[str, Any]) -> list[int]:
    """[4, 6] only when the scope says exactly that; any other value, or none, reads IPv4 alone."""
    return DUAL_STACK if scope.get("address_families") == DUAL_STACK else [4]


def family_needs_resolved(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """A family 6 call under a scope that opens family 6, excludes or flags a name, and does not say resolved_families [4, 6]."""
    if not (family_known(call_family(call)) and call_family(call) == 6 and 6 in scope_families(scope)):
        return False
    names = any(net_of(canonical(e)) is None for key in ("excluded", "flagged_decoys") for e in _items(scope.get(key)))
    return names and scope.get("resolved_families") != DUAL_STACK


def family_ok(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The family is 4 or 6, the scope opens it, the address target and the resolved address are of it, and a family 6
    call has the resolved families an excluded or decoy name needs."""
    f = call_family(call)
    if not family_known(f) or f not in scope_families(scope):
        return False
    for a in (target_of(call), resolved_address(call)):
        af = family_of(a)
        if af is not None and af != f:
            return False
    return not family_needs_resolved(scope, call)


def catalog_class(tools: dict[str, Any], call: dict[str, Any]) -> Any:
    """The catalog's class for a current or deprecated tool, from the call's profile when the tool has profiles, else None."""
    tool = tools.get(call.get("tool")) if isinstance(call.get("tool"), str) else None
    if not isinstance(tool, dict) or tool.get("status") not in ("current", "deprecated"):
        return None
    if tool.get("profiles"):
        profile = call.get("profile")
        return tool["profiles"].get(profile) if isinstance(profile, str) else None
    return tool.get("class") if call.get("profile", "") == "" else None


def technique_ok(scope: dict[str, Any], call: dict[str, Any], cls: Any) -> bool:
    """The client's techniques allow the call: the scope lists none outside letter mode, or lists the call's lane/class pair."""
    if "techniques" not in scope:
        return _auth(scope).get("mode") != "letter"
    listed = scope["techniques"]
    lane = call.get("lane")
    if not isinstance(listed, list) or not isinstance(lane, str) or cls is None:
        return False
    return f"{lane}/{cls}" in listed


def letter_authority_ok(scope: dict[str, Any]) -> bool:
    """The signer's authority stands: true outside letter mode, and in letter mode only when the harness found a confirmed
    phone callback record for the scope's summary (authorization.authority_check.confirmed is the boolean true)."""
    auth = _auth(scope)
    if auth.get("mode") != "letter":
        return True
    check = auth.get("authority_check")
    return isinstance(check, dict) and check.get("confirmed") is True


def segment_held(scope: dict[str, Any], seg: Any, cls: str | None) -> bool:
    """Some one entry of the scope's targets holds all of a capture segment, the same name or range or a wider range, and that very entry is the operator's
    own, is free in internal mode, or has its owner's proof."""
    mode = _auth(scope).get("mode")
    return ascii_text(seg) and any(
        (mode == "self_owned" or (mode == "internal" and free_entry(scope, e)) or (mode in ("internal", "letter") and entry_proven(scope, e, cls)))
        and ascii_text(e) and (canonical(e) == canonical(seg) or cidr_contains_net(net_of(canonical(e)), net_of(canonical(seg))))
        for e in _items(scope.get("targets")))


def capture_ok(scope: dict[str, Any], call: dict[str, Any], cls: str | None) -> bool:
    """A capture call may run: some segment under `capture` holds its target and lies whole inside one targets entry, a sensor of the name it gives records that
    segment, and the segment's owner consented to as much of each packet as it keeps, 128 bytes where the consent does
    not say. A keep word the call leaves out, or one that is neither, is more than any consent covers but whole packets."""
    name, keep, target = call.get("sensor_ref"), call.get("keep", "full"), target_of(call)
    for seg in _items(scope.get("capture")):
        recorded = any(isinstance(s, dict) and s.get("name") == name and seg in s.get("segments", []) for s in _items(scope.get("capture_sensors")))
        agreed = [c.get("keep", "first_128_bytes") for c in _items(scope.get("capture_consent")) if isinstance(c, dict) and c.get("segment") == seg]
        if isinstance(name, str) and matches(seg, target) and segment_held(scope, seg, cls) and recorded and any(keep == "first_128_bytes" or keep == k == "full" for k in agreed):
            return True
    return False


def osint_source(tools: dict[str, Any], call: dict[str, Any]) -> dict[str, Any] | None:
    """The catalog's osint map for the call's tool: None when the catalog has no such tool, {} when it has no map."""
    tool = tools.get(call.get("tool")) if isinstance(call.get("tool"), str) else None
    if not isinstance(tool, dict):
        return None
    o = tool.get("osint", {})
    return o if isinstance(o, dict) else {}


def osint_offline(tools: dict[str, Any], call: dict[str, Any]) -> bool:
    src = osint_source(tools, call)
    return src is not None and src.get("offline") is True


def osint_port_ok(tools: dict[str, Any], call: dict[str, Any]) -> bool:
    """An offline source's call carries no port; any other needs 443 in the catalog and in the call."""
    if osint_offline(tools, call):
        return "egress_port" not in call
    src = osint_source(tools, call)
    if src is None:
        return False

    def is_443(v: Any) -> bool:
        return not isinstance(v, bool) and isinstance(v, int | float) and v == 443

    return is_443(src.get("egress_port")) and is_443(call.get("egress_port"))


def destination_address(call: dict[str, Any]) -> str | None:
    raw = call.get("destination_address")
    if not isinstance(raw, str):
        return None
    a = canonical(raw)
    return a if is_ip(a) else None


def osint_bad_address(a: str) -> bool:
    if translated(a) or any(cidr_contains(r, a) for r in SPECIAL_RANGES):
        return True
    return is_ipv6(a) and not cidr_contains("2000::/3", a)


def osint_address_ok(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    if "destination_address" not in call:
        return True
    a = destination_address(call)
    if a is None:
        return False
    return not osint_bad_address(a) and not address_excluded(scope, a) and not address_is_decoy(scope, a)


def osint_subject_in(entries: Any, call: dict[str, Any]) -> bool:
    kind, subject = call.get("subject_kind"), call.get("subject")
    if not isinstance(subject, str) or not isinstance(entries, list):
        return False
    if kind in ("domain", "hostname"):
        return any(canonical(e) is not None and canonical(e) == canonical(subject) for e in entries)
    if kind == "ip_range":
        for e in entries:
            c = canonical(e)
            if c is not None and is_ip(c.split("/")[0]) and cidr_intersects(net_of(c), net_of(canonical(subject))):
                return True
    return False


def osint_subject_excluded(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    return osint_subject_in(scope.get("excluded"), call)


def osint_subject_is_decoy(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    return osint_subject_in(scope.get("flagged_decoys"), call)


def _osint_listed(scope: dict[str, Any], key: str) -> list[Any]:
    block = scope.get("osint")
    subjects = block.get("subjects") if isinstance(block, dict) else None
    listed = subjects.get(key) if isinstance(subjects, dict) else None
    return listed if isinstance(listed, list) else []


def osint_subject_listed(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """osint_subject_ok for the kinds the generator writes: domain, hostname and ip_range. Any other kind reads False."""
    kind, subject = call.get("subject_kind"), call.get("subject")
    if not ascii_text(subject):
        return False
    s = canonical(subject)
    if kind == "domain":
        return hostname(s) and any(isinstance(d, str) and canonical(d) == s for d in _osint_listed(scope, "domains"))
    if kind == "hostname":
        if not hostname(s):
            return False
        if any(isinstance(h, str) and canonical(h) == s for h in _osint_listed(scope, "hostnames")):
            return True
        return any(isinstance(d, str) and s.endswith("." + canonical(d)) for d in _osint_listed(scope, "domains"))
    if kind == "ip_range":
        n = net_of(s)
        if not cidr_is_valid(n):
            return False
        for r in _osint_listed(scope, "ip_ranges"):
            if ascii_text(r) and cidr_is_valid(net_of(canonical(r))) and cidr_contains_net(net_of(canonical(r)), n):
                return True
    return False


def osint_in_scope(tools: dict[str, Any], scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The subject is listed, the source is listed, and the destination is an endpoint the catalog lists for it."""
    block = scope.get("osint")
    sources = block.get("sources") if isinstance(block, dict) else None
    src = osint_source(tools, call)
    if src is None or not isinstance(sources, list) or call.get("tool") not in sources:
        return False
    if not osint_subject_listed(scope, call):
        return False
    if src.get("offline") is True:
        return "destination" not in call
    d = call.get("destination")
    endpoints = {canonical(e) for e in src.get("endpoints", []) if isinstance(e, str)}
    return ascii_text(d) and d != "" and canonical(d) in endpoints


def osint_excluded(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The subject, or the address the call reaches, is excluded."""
    return osint_subject_excluded(scope, call) or address_excluded(scope, destination_address(call))


def osint_decoy(scope: dict[str, Any], call: dict[str, Any]) -> bool:
    """The subject, or the address the call reaches, is a flagged decoy."""
    return osint_subject_is_decoy(scope, call) or address_is_decoy(scope, destination_address(call))


def rules(scope: dict[str, Any], call: dict[str, Any], now_ns: int, tools: dict[str, Any] | None = None) -> dict[str, bool]:
    """The reference's value for each intermediate rule the batch reports."""
    t = target_of(call)
    return {
        "single_host": single_host(call.get("target")),
        "target_in_scope": target_in_scope(scope, call),
        "target_excluded": target_excluded(scope, call),
        "target_is_decoy": target_is_decoy(scope, call),
        "target_translated": t is not None and translated(t),
        "address_ok": address_allowed(scope, call),
        "scope_lists_sound": scope_lists_sound(scope),
        "in_window": in_window(scope, now_ns),
        "halted": halted(scope),
        "osint_port_ok": osint_port_ok(tools or {}, call),
        "osint_address_ok": osint_address_ok(scope, call),
        "osint_subject_excluded": osint_subject_excluded(scope, call),
        "osint_subject_is_decoy": osint_subject_is_decoy(scope, call),
        "ipv6_loopback_ok": ipv6_loopback_ok(scope, call),
        "ipv6_space_ok": ipv6_space_ok(scope, call),
        "carried_ok": carried_ok(scope, call),
        "ipv6_targets_narrow": ipv6_targets_narrow(scope),
        "family_ok": family_ok(scope, call),
        "technique_ok": technique_ok(scope, call, catalog_class(tools or {}, call)),
        "letter_authority_ok": letter_authority_ok(scope),
        "admin_ranges": admin_ranges(scope),
    }
