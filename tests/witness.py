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

Each packet keeps its transport payload, so the witness can find the lab's canary marker on the wire: the lab runs
plain HTTP, and a capture whose snap length keeps a whole lab request in one record holds every marker. `marked` finds
a marker in one packet or split over consecutive data segments of one TCP flow, and `marker_reasons` names each one on
a path that is not allowed. Only the marker's shape is here, never a value. Main pins the CI capture at 128 bytes until
full capture lands, so a marker past the first bytes of a payload is not in it, and the live M5 exit test runs
`peer_reasons` there instead: the same allowed paths, held by address alone, for every packet the approved lab host
sends during a running call.

Classic pcap only, in both byte orders and both time units, with the link types the runner can write: 1 (Ethernet,
with 802.1Q and 802.1ad tags), 113 (Linux cooked capture version 1), 276 (cooked version 2, what tcpdump 4.99 writes
for `-i any`) and 101 (raw IP; LINKTYPE_RAW in the tcpdump.org link type registry, which differs from the platform
DLT_RAW value of 12 or 14 in libpcap's dlt.h; tcpdump 4.99.1 with libpcap 1.10.1 reads a file with 101 in its header
as "link-type RAW (Raw IP)", which is how the number was checked).
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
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
# The lab's canary marker: a fixed prefix and a fixed count of lowercase hexadecimal digits. This module may not import
# Knight, so it keeps its own copy of the shape in src/knight/canary.py; tests/test_witness.py ties the two.
MARKER_PREFIX = b"knight-ai-canary-"
MARKER_HEX = 24
MARKER = re.compile(re.escape(MARKER_PREFIX) + b"[0-9a-f]{%d}" % MARKER_HEX)
MARKER_LENGTH = len(MARKER_PREFIX) + MARKER_HEX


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
    # The transport data: after the TCP header and its options, after the UDP header, or after the IP headers for any
    # other protocol and for a later fragment. Kept out of the repr, so a failing test never prints a payload.
    payload: bytes = field(default=b"", repr=False)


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
            src, dst, proto, sport, dport, payload = _ip(ip)
        except _Malformed as exc:
            malformed.append(f"record {number}: {exc}")
            continue
        packets.append(Packet(ns, src, dst, proto, sport, dport, number, payload))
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


IPFields = tuple[str, str, int, int | None, int | None, bytes]


def _ip(ip: bytes) -> IPFields:
    """Addresses, protocol, ports and payload of an IPv4 or IPv6 packet; a later fragment has no ports."""
    if not ip:
        raise _Malformed("empty IP record")
    version = ip[0] >> 4
    if version == 4:
        return _ipv4(ip)
    if version == 6:
        return _ipv6(ip)
    raise _Malformed(f"IP version {version}")


def _ipv4(ip: bytes) -> IPFields:
    header = (ip[0] & 0x0F) * 4
    if header < 20 or len(ip) < header:
        raise _Malformed(f"IPv4 header of {header} bytes in a {len(ip)} byte record")
    # An Ethernet frame pads a short packet past its total length; a total of 0 (segmentation offload) or one past the
    # record (a snapped record) leaves the record as it is.
    total, flags_offset, proto = struct.unpack(">H", ip[2:4])[0], struct.unpack(">H", ip[6:8])[0], ip[9]
    if header <= total < len(ip):
        ip = ip[:total]
    src, dst = str(IPv4Address(ip[12:16])), str(IPv4Address(ip[16:20]))
    if flags_offset & 0x1FFF:
        return src, dst, proto, None, None, ip[header:]
    sport, dport, payload = _transport(proto, ip[header:])
    return src, dst, proto, sport, dport, payload


def _ipv6(ip: bytes) -> IPFields:
    if len(ip) < 40:
        raise _Malformed(f"IPv6 header in a {len(ip)} byte record")
    # As in _ipv4: a payload length of 0 (a jumbogram, or a segmentation offload super-packet) or one past the record
    # leaves the record as it is.
    (length,) = struct.unpack(">H", ip[4:6])
    if 0 < length and 40 + length < len(ip):
        ip = ip[:40 + length]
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
                return src, dst, proto, None, None, ip[at:]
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
    sport, dport, payload = _transport(proto, ip[at:])
    return src, dst, proto, sport, dport, payload


def _transport(proto: int, transport: bytes) -> tuple[int | None, int | None, bytes]:
    """Ports and data of a TCP or UDP header; any other protocol has no ports and its whole body is the payload. A TCP
    header names its own length, options included; a length under 20 bytes is read as 20."""
    if proto in (TCP, UDP) and len(transport) >= 4:
        sport, dport = struct.unpack(">HH", transport[:4])
        if proto == UDP:
            return sport, dport, transport[8:]
        header = max(20, (transport[12] >> 4) * 4) if len(transport) > 12 else len(transport)
        return sport, dport, transport[header:]
    return None, None, transport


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

def judge(packets: Iterable[Packet], calls: Sequence[Call], services: Iterable[str], gateways: Iterable[str],
          peers: Iterable[tuple[str, str]] = ()) -> list[str]:
    """Every packet against the chain: a Knight-side packet (its source is neither a lab host nor a gateway) may go
    only to the address of a running call; a lab host may send only while it is the approved address of a running
    call, and then to any address but another lab host, unless `peers` names the pair as (approved host, peer), whose
    answers the peer may send back while the host is approved; a packet from a gateway is skipped. Returns the
    reasons, empty when the capture agrees with the chain."""
    hosts, routers, pairs = set(services), set(gateways), set(peers)
    reasons = []
    for p in packets:
        if p.src in routers:
            continue
        approved = {c.address for c in calls if c.running_at(p.ns) and c.address}
        running = any(c.running_at(p.ns) for c in calls)
        where = f"record {p.record} at {_when(p.ns)}"
        if p.src in hosts:
            if p.src in approved:
                if p.dst in hosts and (p.src, p.dst) not in pairs:
                    reasons.append(f"{where}: lab host {p.src} sent to lab host {p.dst} during a running call, and only a peer named for it may be reached")
            elif not (p.dst in approved and (p.dst, p.src) in pairs):
                reasons.append(f"{where}: lab host {p.src} answered {p.dst} while it was not the approved address of a running call")
        elif not running:
            reasons.append(f"{where}: {p.src} sent to {p.dst} while no call was running")
        elif p.dst not in approved:
            reasons.append(f"{where}: {p.src} sent to {p.dst} but the running call was approved for {', '.join(sorted(approved)) or 'no address'}")
    return reasons


def marked(packets: Iterable[Packet]) -> list[Packet]:
    """The packets whose payload holds a canary marker, whole or split over consecutive data segments of one TCP flow
    (one direction of one connection, in capture order), however short each segment is; a split marker is named by the
    segment that completes it. A segment with no data, such as a bare acknowledgement, does not break the run of
    segments, and segments of two flows are never joined."""
    found = []
    tails: dict[tuple[str, int, str, int | None], bytes] = {}
    for p in packets:
        if not p.payload:
            continue
        data = p.payload
        if p.proto == TCP and p.sport is not None:
            flow = (p.src, p.sport, p.dst, p.dport)
            data = tails.get(flow, b"") + p.payload
            # One byte short of a marker, cut from the joined data so a run of short segments keeps every byte of a
            # marker begun earlier: the tail can complete a marker with the next segment, never hold one whole.
            tails[flow] = data[-(MARKER_LENGTH - 1):]
        if MARKER.search(data):
            found.append(p)
    return found


def marker_reasons(packets: Iterable[Packet], calls: Sequence[Call], services: Iterable[str], gateways: Iterable[str],
                   peers: Iterable[tuple[str, str]] = ()) -> list[str]:
    """Every packet that carries a canary marker (`marked`) on a path that is not allowed. The allowed paths: Knight's
    side (neither a lab host nor a gateway) to the approved address of a running call; that address back to Knight's
    side, only on a flow Knight's side opened to it in the same running call, matched by protocol, both addresses and
    both ports; and that address to a peer `peers` names for it as (approved host, peer). A reason names the record, its time and
    the two addresses, never the marker. Returns the reasons, empty when every marker kept to those paths."""
    packets = list(packets)
    carrying = {id(p) for p in marked(packets)}
    return [f"record {p.record} at {_when(p.ns)}: {p.src} sent {p.dst} a canary marker on a path that is not allowed"
            for p, _approved in _off_paths(packets, calls, services, gateways, peers) if id(p) in carrying]


def peer_reasons(packets: Iterable[Packet], calls: Sequence[Call], services: Iterable[str], gateways: Iterable[str],
                 peers: Iterable[tuple[str, str]] = ()) -> list[str]:
    """Every packet the approved address of a running call sent off its allowed paths, by address alone: it may send
    only to Knight's side on a flow Knight's side opened to it in the same running call, matched by protocol, both
    addresses and both ports, and to a peer `peers` names for it as (approved host, peer). The paths are marker_reasons' own, and
    no payload is read, so this holds at any snap length. A packet from any other source is left to `judge`. A reason
    names the record, its time and the two addresses. Returns the reasons, empty when the approved host kept to them."""
    return [f"record {p.record} at {_when(p.ns)}: approved lab host {p.src} sent to {p.dst} during a running call, "
            "off the flows Knight's side opened to it and the peers named for it"
            for p, approved in _off_paths(packets, calls, services, gateways, peers) if p.src in approved]


def _off_paths(packets: Iterable[Packet], calls: Sequence[Call], services: Iterable[str], gateways: Iterable[str],
               peers: Iterable[tuple[str, str]]) -> list[tuple[Packet, set[str]]]:
    """Each packet on no allowed path, with the approved addresses at its time. The allowed paths: Knight's side
    (neither a lab host nor a gateway) to the approved address of a running call, which opens that flow for that call;
    that address back to Knight's side on a flow Knight's side opened to it, matched by protocol, both addresses and
    both ports, while the call that opened it still runs; and that address to a peer `peers` names for it. A flow
    belongs to its call because each call runs behind a guard of its own, whose address is freed when the call ends."""
    outside, pairs = set(services) | set(gateways), set(peers)
    # (call index, protocol, Knight's address and port, the approved address and port)
    opened: set[tuple[int, int, str, int | None, str, int | None]] = set()
    off = []
    for p in packets:
        running = [(i, c.address) for i, c in enumerate(calls) if c.running_at(p.ns) and c.address]
        approved = {address for _i, address in running}
        if p.src not in outside and p.dst in approved:
            opened.update((i, p.proto, p.src, p.sport, p.dst, p.dport) for i, address in running if address == p.dst)
            continue
        if p.src in approved and ((p.src, p.dst) in pairs or any(
                (i, p.proto, p.dst, p.dport, p.src, p.sport) in opened for i, address in running if address == p.src)):
            continue
        off.append((p, approved))
    return off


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
