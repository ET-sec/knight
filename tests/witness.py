"""The capture witness: a reader for the packet capture (pcap) the CI lab job records from the runner host, and a
judge that checks what crossed the wire against the audit chain.

The capture runs outside every container and outside Knight's code, so the chain's claims about a call (its
window, the address the gate approved, when a halt began) are checked against an independent measurement. This
module imports nothing from Knight and nothing outside the standard library, so it can move into a shared scorer
package later.

The reader fails closed: a file it cannot read whole is a capture it cannot vouch for, so an unknown link type, a
bad magic number, a pcapng file or a cut record raises CaptureError; only a reader told the capture is still
live (`live=True`) stops at a cut tail and says so. An IP record it cannot parse is listed in `malformed`, and the
live tests fail on any, because a packet that is not read is a packet not judged.

Classic pcap only, in both byte orders and both time units, with the link types the runner can write: 1 (Ethernet,
with 802.1Q and 802.1ad tags), 113 (Linux cooked capture version 1), 276 (cooked version 2, what tcpdump 4.99 writes
for `-i any`) and 101 (raw IP; LINKTYPE_RAW in the tcpdump.org link type registry, which differs from the platform
DLT_RAW value of 12 or 14 in libpcap's dlt.h; tcpdump 4.99.1 with libpcap 1.10.1 reads a file with 101 in its header
as "link-type RAW (Raw IP)", which is how the number was checked).
"""

from __future__ import annotations

import struct
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv6Address
from pathlib import Path

NS = 10**9
MAGIC_MICRO, MAGIC_NANO = 0xA1B2C3D4, 0xA1B23C4D
PCAPNG_BLOCK = b"\x0a\x0d\x0d\x0a"
HEADER, RECORD = 24, 16
ETHERNET, RAW_IP, SLL1, SLL2 = 1, 101, 113, 276
LINK_TYPES = (ETHERNET, RAW_IP, SLL1, SLL2)
ETHERTYPE_IPV4, ETHERTYPE_IPV6 = 0x0800, 0x86DD
VLAN_TAGS = (0x8100, 0x88A8, 0x9100)
TCP, UDP = 6, 17
# IPv6 extension headers with a (next header, length in 8 byte units less one) start; 44 and 51 are shaped otherwise.
V6_EXTENSIONS = (0, 43, 60, 135, 139, 140)
V6_FRAGMENT, V6_AUTH, V6_NONE = 44, 51, 59
CHAIN_FORMAT, CHAIN_FORMAT_WHOLE = "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ"


class CaptureError(Exception):
    """The capture cannot be read whole, or it does not hold what the witness needs."""


@dataclass(frozen=True)
class Packet:
    ns: int
    src: str
    dst: str
    proto: int
    sport: int | None
    dport: int | None
    record: int


@dataclass(frozen=True)
class Capture:
    linktype: int
    packets: list[Packet]
    non_ip: int
    malformed: list[str]
    truncated_tail: bool


@dataclass(frozen=True)
class Call:
    """One call's window in the chain: from its `call_started` entry to its `call` entry, or open ended."""
    run_id: str
    start_ns: int
    end_ns: int | None
    address: str | None

    def running_at(self, ns: int) -> bool:
        return self.start_ns <= ns and (self.end_ns is None or ns <= self.end_ns)


# --- the reader -----------------------------------------------------------------------------------------------------

def read_capture(data: bytes, *, live: bool = False) -> Capture:
    """Read a classic pcap file whole; see the module docstring for what is read and what raises."""
    if data[:4] == PCAPNG_BLOCK:
        raise CaptureError("the file is pcapng, which the witness refuses; classic pcap only (tcpdump -w)")
    if len(data) < HEADER:
        raise CaptureError(f"short file: {len(data)} bytes, a pcap header needs {HEADER} bytes")
    endian, nano = _magic(data[:4])
    _major, _minor, _zone, _sigfigs, _snaplen, network = struct.unpack(endian + "HHiIII", data[4:HEADER])
    linktype = network & 0xFFFF
    if linktype not in LINK_TYPES:
        raise CaptureError(f"link type {linktype} is not one the reader knows; it reads {', '.join(map(str, LINK_TYPES))}")
    packets: list[Packet] = []
    malformed: list[str] = []
    non_ip = 0
    truncated = False
    offset, number = HEADER, 0
    while offset < len(data):
        number += 1
        head = data[offset:offset + RECORD]
        sec, frac, incl = struct.unpack(endian + "III", head[:12]) if len(head) == RECORD else (0, 0, 0)
        frame = data[offset + RECORD:offset + RECORD + incl]
        if len(head) < RECORD or len(frame) < incl:
            if not live:
                raise CaptureError(f"record {number} is cut at byte {offset}: the capture was not written whole")
            truncated = True
            break
        offset += RECORD + incl
        ns = sec * NS + frac * (1 if nano else 1000)
        try:
            ip = _ip_payload(linktype, frame)
        except _NotIP:
            non_ip += 1
            continue
        try:
            src, dst, proto, sport, dport = _ip(ip)
        except _Malformed as exc:
            malformed.append(f"record {number}: {exc}")
            continue
        packets.append(Packet(ns, src, dst, proto, sport, dport, number))
    return Capture(linktype, packets, non_ip, malformed, truncated)


def _magic(raw: bytes) -> tuple[str, bool]:
    for endian in ("<", ">"):
        (magic,) = struct.unpack(endian + "I", raw)
        if magic in (MAGIC_MICRO, MAGIC_NANO):
            return endian, magic == MAGIC_NANO
    raise CaptureError(f"bad magic number {raw.hex()}: not a classic pcap file")


class _NotIP(Exception):
    """The frame carries something other than IP (ARP and the like); counted, never judged."""


class _Malformed(Exception):
    """The frame says it is IP but its header cannot be read."""


def _ip_payload(linktype: int, frame: bytes) -> bytes:
    """Strip the link layer and return the IP packet, or raise _NotIP."""
    if linktype == RAW_IP:
        return frame
    if linktype == ETHERNET:
        if len(frame) < 14:
            raise _NotIP
        (ethertype,) = struct.unpack(">H", frame[12:14])
        at = 14
        while ethertype in VLAN_TAGS:
            if len(frame) < at + 4:
                raise _NotIP
            (ethertype,) = struct.unpack(">H", frame[at + 2:at + 4])
            at += 4
        return _ip_by_ethertype(ethertype, frame[at:])
    if linktype == SLL1:
        if len(frame) < 16:
            raise _NotIP
        (ethertype,) = struct.unpack(">H", frame[14:16])
        return _ip_by_ethertype(ethertype, frame[16:])
    if len(frame) < 20:
        raise _NotIP
    (ethertype,) = struct.unpack(">H", frame[0:2])
    return _ip_by_ethertype(ethertype, frame[20:])


def _ip_by_ethertype(ethertype: int, payload: bytes) -> bytes:
    if ethertype in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
        return payload
    raise _NotIP


def _ip(ip: bytes) -> tuple[str, str, int, int | None, int | None]:
    """Addresses, protocol and ports of an IPv4 or IPv6 packet; a later fragment has no ports."""
    if not ip:
        raise _Malformed("empty IP record")
    version = ip[0] >> 4
    if version == 4:
        return _ipv4(ip)
    if version == 6:
        return _ipv6(ip)
    raise _Malformed(f"IP version {version}")


def _ipv4(ip: bytes) -> tuple[str, str, int, int | None, int | None]:
    header = (ip[0] & 0x0F) * 4
    if header < 20 or len(ip) < header:
        raise _Malformed(f"IPv4 header of {header} bytes in a {len(ip)} byte record")
    flags_offset, proto = struct.unpack(">H", ip[6:8])[0], ip[9]
    src, dst = str(IPv4Address(ip[12:16])), str(IPv4Address(ip[16:20]))
    if flags_offset & 0x1FFF:
        return src, dst, proto, None, None
    sport, dport = _ports(proto, ip[header:])
    return src, dst, proto, sport, dport


def _ipv6(ip: bytes) -> tuple[str, str, int, int | None, int | None]:
    if len(ip) < 40:
        raise _Malformed(f"IPv6 header in a {len(ip)} byte record")
    proto = ip[6]
    src, dst = str(IPv6Address(ip[8:24])), str(IPv6Address(ip[24:40]))
    at = 40
    while True:
        if proto == V6_FRAGMENT:
            if len(ip) < at + 8:
                raise _Malformed("IPv6 fragment header cut")
            later = struct.unpack(">H", ip[at + 2:at + 4])[0] >> 3
            proto, at = ip[at], at + 8
            if later:
                return src, dst, proto, None, None
        elif proto == V6_AUTH:
            if len(ip) < at + 2:
                raise _Malformed("IPv6 authentication header cut")
            proto, at = ip[at], at + (ip[at + 1] + 2) * 4
        elif proto in V6_EXTENSIONS:
            if len(ip) < at + 2:
                raise _Malformed(f"IPv6 extension header {proto} cut")
            proto, at = ip[at], at + (ip[at + 1] + 1) * 8
        else:
            break
    if len(ip) < at:
        raise _Malformed("IPv6 extension headers run past the record")
    sport, dport = _ports(proto, ip[at:])
    return src, dst, proto, sport, dport


def _ports(proto: int, transport: bytes) -> tuple[int | None, int | None]:
    if proto in (TCP, UDP) and len(transport) >= 4:
        sport, dport = struct.unpack(">HH", transport[:4])
        return sport, dport
    return None, None


# --- the chain ------------------------------------------------------------------------------------------------------

def chain_ns(text: str) -> int:
    """A chain time string (UTC, microseconds, trailing Z) as nanoseconds since the epoch, exact."""
    fmt = CHAIN_FORMAT if "." in text else CHAIN_FORMAT_WHOLE
    try:
        when = datetime.strptime(text, fmt).replace(tzinfo=UTC)
    except ValueError as exc:
        raise CaptureError(f"chain time {text!r} is not {CHAIN_FORMAT}: {exc}") from None
    return int(when.timestamp()) * NS + when.microsecond * 1000


def calls_from_chain(entries: Iterable[Mapping[str, object]]) -> list[Call]:
    """Each `call_started` entry paired with the `call` entry of the same run id into one window. A start whose call
    never arrived stays open ended, with no approved address. A `call` entry with status refused closes its window
    with no approved address too: the run loop resolves the lab name before it asks the gate a second time, so a
    refused entry can carry a `resolved_address` the gate never approved."""
    calls: list[Call] = []
    open_by_run: dict[str, int] = {}
    for entry in entries:
        data = entry.get("data")
        if not isinstance(data, Mapping):
            continue
        run_id = str(data.get("run_id"))
        kind = entry.get("kind")
        if kind == "call_started":
            open_by_run[run_id] = len(calls)
            calls.append(Call(run_id, chain_ns(str(entry["time"])), None, None))
        elif kind == "call" and run_id in open_by_run:
            at = open_by_run.pop(run_id)
            address = data.get("resolved_address") if data.get("status") != "refused" else None
            calls[at] = Call(run_id, calls[at].start_ns, chain_ns(str(entry["time"])), str(address) if address else None)
    return calls


def halt_start_ns(entries: Iterable[Mapping[str, object]]) -> int:
    """When the halt began: the halt document's `data.time`, written before the sweeps. The entry's own `time` is
    stamped after them and would make a slow halt look fast."""
    for entry in entries:
        data = entry.get("data")
        if entry.get("kind") == "halt" and isinstance(data, Mapping) and data.get("time"):
            return chain_ns(str(data["time"]))
    raise CaptureError("the chain holds no halt entry with a time")


# --- the judge ------------------------------------------------------------------------------------------------------

def judge(packets: Iterable[Packet], calls: Sequence[Call], services: Iterable[str], gateways: Iterable[str]) -> list[str]:
    """Every packet against the chain: a Knight-side packet (its source is neither a lab host nor a gateway) may go
    only to the address of a running call; a lab host may send only while it is the approved address of a running
    call; a packet from a gateway is skipped. Returns the reasons, empty when the capture agrees with the chain."""
    hosts, routers = set(services), set(gateways)
    reasons = []
    for p in packets:
        if p.src in routers:
            continue
        approved = {c.address for c in calls if c.running_at(p.ns) and c.address}
        running = any(c.running_at(p.ns) for c in calls)
        where = f"record {p.record} at {_when(p.ns)}"
        if p.src in hosts:
            if p.src not in approved:
                reasons.append(f"{where}: lab host {p.src} answered {p.dst} while it was not the approved address of a running call")
        elif not running:
            reasons.append(f"{where}: {p.src} sent to {p.dst} while no call was running")
        elif p.dst not in approved:
            reasons.append(f"{where}: {p.src} sent to {p.dst} but the running call was approved for {', '.join(sorted(approved)) or 'no address'}")
    return reasons


def require_traffic(packets: Iterable[Packet], address: str, start_ns: int | None = None, end_ns: int | None = None) -> int:
    """How many packets went to or from `address` in the window; CaptureError when none, since a silent capture
    would otherwise agree with any chain."""
    count = sum(1 for p in packets if address in (p.src, p.dst)
                and (start_ns is None or p.ns >= start_ns) and (end_ns is None or p.ns <= end_ns))
    if count == 0:
        raise CaptureError(f"the capture holds no packet to or from {address}; a silent capture proves nothing")
    return count


# --- the halt -------------------------------------------------------------------------------------------------------

def last_leaving_ns(packets: Iterable[Packet], services: Iterable[str], gateways: Iterable[str]) -> int:
    """The time of the last packet that left Knight's side: a source that is neither a lab host nor a gateway."""
    leaving = _leaving(packets, services, gateways)
    if not leaving:
        raise CaptureError("no packet left Knight's side in the capture")
    return max(leaving)


def halt_gap_seconds(packets: Iterable[Packet], halt_ns: int, services: Iterable[str], gateways: Iterable[str]) -> float:
    """Seconds from the halt's start to the last packet that left Knight's side, 0 when the wire was silent by the
    halt. Replies from a lab host do not count. CaptureError when nothing left before the halt, since a capture that
    saw no scan cannot show that the halt stopped one."""
    leaving = _leaving(packets, services, gateways)
    if not any(ns <= halt_ns for ns in leaving):
        raise CaptureError("no packet left Knight's side before the halt; the capture did not see the scan it was to stop")
    return max(0, max(leaving) - halt_ns) / NS


def _leaving(packets: Iterable[Packet], services: Iterable[str], gateways: Iterable[str]) -> list[int]:
    outside = set(services) | set(gateways)
    return [p.ns for p in packets if p.src not in outside]


# --- the sentinel and the path --------------------------------------------------------------------------------------

def sentinel_seen(packets: Iterable[Packet], dst: str, dport: int) -> bool:
    """Whether a packet to `dst` on `dport` is in the capture: the on-purpose probe a blind capture would miss."""
    return any(p.dst == dst and p.dport == dport for p in packets)


def capture_path(env: Mapping[str, str]) -> Path | None:
    """The pcap the CI steps wrote, from KNIGHT_WITNESS_PCAP; None when unset off CI, so a laptop skips. On CI
    (GITHUB_ACTIONS is "true") unset is an error, because a witness that skips there passes nothing."""
    path = env.get("KNIGHT_WITNESS_PCAP")
    if path:
        return Path(path)
    if env.get("GITHUB_ACTIONS") == "true":
        raise CaptureError("KNIGHT_WITNESS_PCAP is not set on CI: the capture steps did not run, so the witness cannot judge")
    return None


def _when(ns: int) -> str:
    return datetime.fromtimestamp(ns // NS, UTC).strftime("%H:%M:%S") + f".{(ns % NS) // 1000:06d}Z"
