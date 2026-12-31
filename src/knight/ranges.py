"""The ranges internal mode reaches with no owner's proof (decision 0030, OQ4).

internal mode reached any address on an approver and a ticket (07 AUTHZ-06).
It now reaches two kinds of range with no proof from the owner:

- the private ranges, RFC 1918 and fc00::/7 (`FREE`), the gate's
  `private_ranges`;
- the ranges the administrator lists under `[internal] ranges` in the
  administrator's file (passkey.admin_path, /etc/knight/knight.toml), which
  must be owned by root and writable by no one else, as the passkey settings
  there are. Each is written address/prefix in its one spelling (RFC 5952 for
  IPv6), with no host bits, and clear of every never-connect row, loopback
  included: an IPv4 range a /22 or smaller, an IPv6 range a /48 or smaller
  inside global unicast space (2000::/3) or unique local space (fc00::/7). A
  bad entry refuses the whole file, so a typo never widens what internal mode
  reaches.

Any other address needs the proof letter mode needs. The harness writes the
list under `authorization.admin_ranges` (scope.HARNESS_FIELDS, so a value in
the scope file is discarded). The list is one for the machine, and an
engagement's audit chain goes to its client, so the chain never gets the
whole list: each time the list or the scope's part of it
changes, it gets how many ranges there are, a hash of them under the
engagement's own key, and the ranges the scope's own targets meet. A file
refused whole is written as the empty list in force, and why is said by
`knight doctor` alone, since the reason quotes the file.

The never-connect list (`NEVER`) is addresses.NEVER_V4 and NEVER_V6 without
loopback, the gate's `never_connect_ranges`: the gate refuses it in every
mode, and the run loop refuses a loopback target off the lab itself. The IPv6
cloud metadata rows sit inside fc00::/7, so neither side counts them free. tests/test_ranges.py holds
each list equal to the gate's.

The administrator's file stops an agent running as the operator's user from
widening the list; it does not stop anyone with root (docs/engineering/known-gaps.md).

Acronyms: Internet Protocol (IP), IP version 4 and 6 (IPv4, IPv6), Request
for Comments (RFC).
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from knight import addresses, audit, mac_ranges, passkey

# The private ranges, in the gate's order.
FREE: tuple[addresses.Network, ...] = tuple(ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
# The never-connect rows the gate refuses in every mode: the harness's rows of both families without loopback.
NEVER: tuple[addresses.Network, ...] = tuple(n for n, kind in (*addresses.NEVER_V4, *addresses.NEVER_V6) if kind != "loopback")
# The widest range the administrator may list, IPv4 and IPv6.
ADMIN_MIN_PREFIX = 22
ADMIN_MIN_PREFIX_V6 = 48
# The IPv6 space an administrator's range must sit in: global unicast and unique local space.
ADMIN_SPACE_V6 = (ipaddress.IPv6Network("2000::/3"), ipaddress.IPv6Network("fc00::/7"))
# The audit entry that records the list in force.
KIND = "internal_ranges"


class RangesError(Exception):
    """The administrator's list cannot be trusted or read; internal mode then reaches the private ranges only."""


def parse(value: Any, where: str) -> str:
    """One administrator's range in its one spelling, or RangesError saying what is wrong with it."""
    if not isinstance(value, str) or "/" not in value:
        raise RangesError(f"{where}: {value!r} is not an IPv4 or IPv6 range written as address/prefix")
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise RangesError(f"{where}: {value!r} is not an IPv4 or IPv6 range written as address/prefix") from exc
    if net.version == 6:
        return _parse_v6(value, net, where)
    address, _, prefix = value.partition("/")
    if str(ipaddress.ip_address(address)) != address or str(net.prefixlen) != prefix:
        raise RangesError(f"{where}: {value!r} is not an IPv4 range written as address/prefix")
    if net.prefixlen < ADMIN_MIN_PREFIX:
        raise RangesError(f"{where}: {value} is wider than a /{ADMIN_MIN_PREFIX}; list a /{ADMIN_MIN_PREFIX} or smaller")
    if net.network_address != ipaddress.ip_address(address):
        raise RangesError(f"{where}: {value} has host bits set; write {net}")
    for row, kind in addresses.NEVER_V4:
        if net.overlaps(row):
            raise RangesError(f"{where}: {value} overlaps {row} on the never-connect list ({kind}), which no target can be")
    return str(net)


def _parse_v6(value: str, net: addresses.Network, where: str) -> str:
    """One administrator's IPv6 range: RFC 5952 spelling, /48 or smaller, no host bits, in unicast space, off the never list."""
    address, _, prefix = value.partition("/")
    if str(ipaddress.ip_address(address)) != address or str(net.prefixlen) != prefix:
        raise RangesError(f"{where}: {value!r} is not an IPv6 range written as address/prefix in its one spelling; write {net}")
    if net.prefixlen < ADMIN_MIN_PREFIX_V6:
        raise RangesError(f"{where}: {value} is wider than a /{ADMIN_MIN_PREFIX_V6}; list a /{ADMIN_MIN_PREFIX_V6} or smaller")
    if net.network_address != ipaddress.ip_address(address):
        raise RangesError(f"{where}: {value} has host bits set; write {net}")
    if not any(net.subnet_of(space) for space in ADMIN_SPACE_V6):  # type: ignore[arg-type]
        raise RangesError(f"{where}: {value} is outside IPv6 global unicast space (2000::/3) and unique local space (fc00::/7)")
    for row, kind in addresses.NEVER_V6:
        if net.overlaps(row):
            raise RangesError(f"{where}: {value} overlaps {row} on the never-connect list ({kind}), which no target can be")
    return str(net)


def admin_ranges() -> list[str]:
    """The administrator's list, [] when there is no file or it lists nothing. Raises RangesError when it cannot be trusted."""
    path = passkey.admin_path()
    try:
        doc = passkey._read_toml(path)
    except passkey.PasskeyError as exc:
        raise RangesError(str(exc)) from exc
    if doc is None:
        return []
    try:
        why = passkey._admin_secure(path)
    except OSError as exc:
        raise RangesError(f"cannot read {path}: {exc}") from exc
    if why:
        raise RangesError(f"refusing the administrator's internal ranges: {why}")
    table = _internal_table(path, doc)
    listed = table.get("ranges", [])
    if not isinstance(listed, list):
        raise RangesError(f"{path}: [internal] ranges is a list of IPv4 and IPv6 ranges")
    return [parse(value, f"{path}: [internal] ranges") for value in listed]


def _internal_table(path: Path, doc: dict[str, Any]) -> dict[str, Any]:
    """The [internal] table of the administrator's file, {} when there is none; RangesError for a table of another shape."""
    if "internal" not in doc:
        return {}
    table = doc["internal"]
    if not isinstance(table, dict) or set(table) - {"ranges", "cloud_subjects"}:
        raise RangesError(f"{path}: [internal] takes only a ranges list and a cloud_subjects list")
    return table


# A cloud subject the administrator lists: `provider:id`, as scope.CLOUD_PROVIDERS and scope.CLOUD_SUBJECT_ID spell them.
CLOUD_SUBJECT = re.compile(r"(github):([A-Za-z0-9][A-Za-z0-9._-]{0,127})")


def admin_cloud_subjects() -> list[str]:
    """The cloud subjects the administrator lists under [internal] cloud_subjects, each `provider:id` in lower case, []
    when there is no file or it lists none. Raises RangesError when the file cannot be
    trusted, or for an entry of another form, so a typo never widens what internal mode reads."""
    path = passkey.admin_path()
    try:
        doc = passkey._read_toml(path)
    except passkey.PasskeyError as exc:
        raise RangesError(str(exc)) from exc
    if doc is None:
        return []
    try:
        why = passkey._admin_secure(path)
    except OSError as exc:
        raise RangesError(f"cannot read {path}: {exc}") from exc
    if why:
        raise RangesError(f"refusing the administrator's cloud subjects: {why}")
    listed = _internal_table(path, doc).get("cloud_subjects", [])
    if not isinstance(listed, list) or not all(isinstance(v, str) and CLOUD_SUBJECT.fullmatch(v) for v in listed):
        raise RangesError(f"{path}: [internal] cloud_subjects is a list of provider:id, github the one provider")
    return sorted({v.lower() for v in listed})


def _within(net: addresses.Network, admin: list[str]) -> bool:
    for text in [*map(str, FREE), *admin]:
        free = ipaddress.ip_network(text)
        if free.version == net.version and net.subnet_of(free):  # type: ignore[arg-type]
            return True
    return False


def free_entry(entry: Any, admin: list[str]) -> bool:
    """Whether a scope entry lies wholly inside the private ranges or the administrator's list, as the gate's free_entry reads it."""
    if not isinstance(entry, str):
        return False
    try:
        net = ipaddress.ip_network(addresses.canonical(entry.lower().rstrip(".")), strict=False)
    except (ValueError, addresses.AddressError):
        return False
    return _within(net, admin)


def free_address(address: Any, admin: list[str]) -> bool:
    """Whether internal mode reaches an address with no proof: inside a free range and on no never-connect row."""
    if not isinstance(address, str):
        return False
    try:
        ip = ipaddress.ip_address(addresses.canonical(address))
    except (ValueError, addresses.AddressError):
        return False
    if mac_ranges.never_kind(ip) is not None:
        return False
    return _within(ipaddress.ip_network(ip), admin)


def sha256(listed: list[str]) -> str:
    return passkey.digest_json(listed)


def own(targets: Any, listed: list[str]) -> list[str]:
    """The ranges of `listed` a scope's own address targets meet, in the list's order. A name meets none: the address it
    resolves to stands in the entry of each call that reached it."""
    nets = []
    for entry in targets if isinstance(targets, list) else []:
        try:
            nets.append(ipaddress.ip_network(addresses.canonical(entry.lower().rstrip(".")), strict=False))
        except (AttributeError, ValueError, addresses.AddressError):
            continue
    return [text for text in listed if any(n.version == r.version and n.overlaps(r) for r in (ipaddress.ip_network(text),) for n in nets)]


def _keyed(engagement: str, listed: list[str]) -> str | None:
    """The list's hash under the engagement's own key, or None before it has one. A plain hash of a short list confirms a
    guess, and the client who gets the chain could guess every range there is."""
    from knight import loot

    try:
        return loot.handle(engagement, KIND, sha256(listed), 64)[2:]
    except loot.LootError:
        return None


# What the chain says of a file refused whole.
REFUSED = "the administrator's file was refused whole, so its list opens nothing; knight doctor on this machine says why"


def record(engagement: str, listed: list[str], targets: Any = None, refused: bool = False) -> None:
    """Write the list in force into the engagement's chain when it, or the scope's part of it, differs from the last one recorded.

    The entry holds how many ranges are listed, the list's keyed hash (`_keyed`) and the ranges `targets`, the scope's
    own, meet (`own`): never another range, and never the file's path. An empty list is written only once a list was
    recorded, so an engagement that never had one gets no entry. `refused` says a file was refused whole; its entry
    records the empty list in force with REFUSED. Raises audit.AuditError when the chain cannot be read or written.
    """
    text = audit.read_text(engagement)
    if not listed and (text is None or f'"{KIND}"' not in text):
        return
    data: dict[str, Any] = {"count": len(listed), "list_hmac": _keyed(engagement, listed), "ranges": own(targets, listed)}
    if refused:
        data["refused"] = REFUSED
    # An unterminated last line was never an entry, as passkey.record_policy reads it.
    entries = audit.verified_entries(audit.whole_lines(text)[0], engagement) if text else []
    last = next((e for e in reversed(entries) if e["kind"] == KIND), None)
    if last is not None and last["data"] == data:
        return
    audit.append(engagement, KIND, data)
