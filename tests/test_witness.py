"""The capture witness's reader and judge (tests/witness.py): a classic pcap built in code is read in every form the lab
runner can write, and what crossed the wire is checked against the audit chain's call windows and halt time.

Every fixture is built here, byte by byte, with 172.20.0.0/24, a private range shaped like the lab's Docker network and
inside the 172.18 to 172.31 pool the CI step picks from: Juice Shop .2, the lure .4, the sink .9, the gateway .1 and
Knight's side .50. It is not a documentation range; the IPv6 fixtures use 2001:db8::/32, which is one. No capture tool
runs on this machine."""

import importlib
import struct
import time
import types
from pathlib import Path

import pytest

import witness

LAB = "172.20.0.0/24"
JUICE, LURE, SINK, GATEWAY, KNIGHT = "172.20.0.2", "172.20.0.4", "172.20.0.9", "172.20.0.1", "172.20.0.50"
SERVICES = {JUICE, LURE, SINK}
GATEWAYS = {GATEWAY}
# 2026-10-27T03:00:00Z, the chain's fixed epoch second; every time below is an offset from it.
T0 = 1793070000
NS = 10**9
IPV4, IPV6, ARP, VLAN, QINQ = 0x0800, 0x86DD, 0x0806, 0x8100, 0x88A8
TCP, UDP = 6, 17
V6_KNIGHT, V6_JUICE = "2001:db8::50", "2001:db8::2"


# --- packet builders ----------------------------------------------------------------------------------------------

def _addr4(text):
    return bytes(int(part) for part in text.split("."))


def _addr6(text):
    head, _, tail = text.partition("::")
    left = [int(h, 16) for h in head.split(":") if h]
    right = [int(h, 16) for h in tail.split(":") if h]
    words = left + [0] * (8 - len(left) - len(right)) + right
    return struct.pack(">8H", *words)


def tcp(sport, dport):
    """A TCP header with the ports and a SYN flag, no options."""
    return struct.pack(">HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x02, 65535, 0, 0)


def ipv4(src, dst, sport=40000, dport=3000, *, proto=TCP, frag_offset=0, more_fragments=False, version=4, payload=None):
    body = tcp(sport, dport) if payload is None else payload
    flags = (0x2000 if more_fragments else 0) | (frag_offset & 0x1FFF)
    head = struct.pack(">BBHHHBBH4s4s", (version << 4) | 5, 0, 20 + len(body), 1, flags, 64, proto, 0,
                       _addr4(src), _addr4(dst))
    return head + body


def ipv6(src, dst, sport=40000, dport=3000, *, ext=(), proto=TCP, payload=None):
    """An IPv6 packet; `ext` lists extension header numbers (0 hop-by-hop, 60 destination options, 44 fragment) placed
    before the transport header, each with an empty body."""
    body = tcp(sport, dport) if payload is None else payload
    chain = list(ext) + [proto]
    parts = []
    for i, number in enumerate(ext):
        following = chain[i + 1]
        if number == 44:
            parts.append(struct.pack(">BBHI", following, 0, 0, 1))
        else:
            parts.append(struct.pack(">BB", following, 0) + b"\x00" * 6)
    tail = b"".join(parts) + body
    head = struct.pack(">IHBB16s16s", 6 << 28, len(tail), chain[0], 64, _addr6(src), _addr6(dst))
    return head + tail


def eth(payload, ethertype=IPV4, *, vlan=None, qinq=None):
    """An Ethernet frame; `vlan` adds an 802.1Q tag and `qinq` an 802.1ad tag outside it."""
    tags = b""
    if qinq is not None:
        tags += struct.pack(">HH", QINQ, qinq)
    if vlan is not None:
        tags += struct.pack(">HH", VLAN, vlan)
    elif qinq is not None:
        tags += struct.pack(">HH", VLAN, 1)
    return b"\x02" * 6 + b"\x02" * 5 + b"\x03" + tags + struct.pack(">H", ethertype) + payload


def sll(payload, proto=IPV4):
    """Linux cooked capture version 1: packet type, ARPHRD, address length, address, protocol."""
    return struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 6 + b"\x00\x00", proto) + payload


def sll2(payload, proto=IPV4):
    """Linux cooked capture version 2, what tcpdump 4.99 writes for `-i any`."""
    return struct.pack(">HHIHBB8s", proto, 0, 3, 1, 0, 6, b"\x02" * 6 + b"\x00\x00") + payload


def pcap(records, linktype=1, endian="<", nano=False, snaplen=262144):
    """A classic pcap file: the 24 byte header, then (seconds, fraction, frame) records, joined once. A frame longer
    than `snaplen` is cut to it, as tcpdump -s does: the record's captured length is the cut and its original length
    the whole frame."""
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    header = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype)
    return b"".join([header] + [struct.pack(endian + "IIII", sec, frac, len(frame[:snaplen]), len(frame)) + frame[:snaplen]
                                for sec, frac, frame in records])


def at(seconds, frame):
    """A record stamped `seconds` after T0, in microseconds."""
    whole = int(seconds)
    return (T0 + whole, round((seconds - whole) * 10**6), frame)


def packets_of(records, **kw):
    return witness.read_capture(pcap(records, **kw)).packets


# --- chain builders -----------------------------------------------------------------------------------------------

def stamp(seconds):
    whole = int(seconds)
    micro = round((seconds - whole) * 10**6)
    hours, rest = divmod(whole, 3600)
    minutes, secs = divmod(rest, 60)
    return f"2026-10-27T{3 + hours:02d}:{minutes:02d}:{secs:02d}.{micro:06d}Z"


def started(seq, run_id, seconds):
    return {"seq": seq, "time": stamp(seconds), "kind": "call_started", "data": {"run_id": run_id, "lane": "scout", "tool": "nmap"}}


def call(seq, run_id, seconds, address, start_entry=None, status="ok"):
    return {"seq": seq, "time": stamp(seconds), "kind": "call",
            "data": {"run_id": run_id, "status": status, "resolved_address": address, "start_entry": start_entry}}


def halt(seq, doc_seconds, entry_seconds):
    return {"seq": seq, "time": stamp(entry_seconds), "kind": "halt",
            "data": {"halted": True, "reason": "test", "by": "ci", "time": stamp(doc_seconds)}}


def window(start, end, address, run_id="r1"):
    return witness.calls_from_chain([started(1, run_id, start), call(2, run_id, end, address, 1)])


# --- the reader -----------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("endian", ["<", ">"])
@pytest.mark.parametrize("nano", [False, True])
def test_the_same_frame_reads_alike_in_either_byte_order_and_time_unit(endian, nano):
    frac = 250_001_000 if nano else 250_001
    read = witness.read_capture(pcap([(T0 + 1, frac, eth(ipv4(KNIGHT, JUICE, 41000, 3000)))], 1, endian, nano))
    assert read.linktype == 1 and read.non_ip == 0 and read.malformed == [] and read.truncated_tail is False
    [p] = read.packets
    assert (p.ns, p.src, p.dst, p.proto, p.sport, p.dport) == ((T0 + 1) * NS + 250_001_000, KNIGHT, JUICE, TCP, 41000, 3000)


@pytest.mark.parametrize("linktype, frame", [
    (1, eth(ipv4(KNIGHT, JUICE, 41000, 3000))),
    (1, eth(ipv4(KNIGHT, JUICE, 41000, 3000), vlan=7)),
    (1, eth(ipv4(KNIGHT, JUICE, 41000, 3000), qinq=9, vlan=7)),
    (113, sll(ipv4(KNIGHT, JUICE, 41000, 3000))),
    (276, sll2(ipv4(KNIGHT, JUICE, 41000, 3000))),
    (101, ipv4(KNIGHT, JUICE, 41000, 3000)),
], ids=["ethernet", "802.1q", "802.1ad", "cooked-v1", "cooked-v2", "raw-ip"])
def test_every_link_type_the_runner_can_write_gives_the_same_addresses_and_ports(linktype, frame):
    [p] = packets_of([at(1.5, frame)], linktype=linktype)
    assert (p.src, p.dst, p.proto, p.sport, p.dport) == (KNIGHT, JUICE, TCP, 41000, 3000)
    assert p.ns == (T0 + 1) * NS + 500_000_000


def test_ipv6_ports_are_read_through_two_extension_headers():
    [p] = packets_of([at(1, eth(ipv6(V6_KNIGHT, V6_JUICE, 41000, 3000, ext=(0, 60)), IPV6))])
    assert (p.src, p.dst, p.proto, p.sport, p.dport) == (V6_KNIGHT, V6_JUICE, TCP, 41000, 3000)


def test_a_first_fragment_keeps_its_ports_and_a_later_fragment_has_none():
    # A first fragment, offset 0 with more fragments to come, carries the transport header, so sentinel_seen and the
    # judge's port checks read it; a later fragment keeps its addresses and has no ports.
    udp = struct.pack(">HHHH", 40000, 3000, 8, 0)
    first6 = ipv6(V6_KNIGHT, V6_JUICE, ext=(44,), proto=UDP, payload=udp)
    first6 = first6[:42] + struct.pack(">H", 1) + first6[44:]
    later6 = first6[:42] + struct.pack(">H", 185 << 3) + first6[44:]
    first4, later4, v6_first, v6_later = packets_of([
        at(1, eth(ipv4(KNIGHT, JUICE, proto=UDP, more_fragments=True, payload=udp))),
        at(1.5, eth(ipv4(KNIGHT, JUICE, frag_offset=185, proto=UDP, payload=udp))),
        at(2, eth(first6, IPV6)),
        at(2.5, eth(later6, IPV6)),
    ])
    assert (first4.src, first4.dst, first4.proto, first4.sport, first4.dport) == (KNIGHT, JUICE, UDP, 40000, 3000)
    assert (later4.src, later4.dst, later4.proto, later4.sport, later4.dport) == (KNIGHT, JUICE, UDP, None, None)
    assert (v6_first.src, v6_first.dst, v6_first.proto, v6_first.sport, v6_first.dport) == (V6_KNIGHT, V6_JUICE, UDP, 40000, 3000)
    assert (v6_later.src, v6_later.dst, v6_later.proto, v6_later.sport, v6_later.dport) == (V6_KNIGHT, V6_JUICE, UDP, None, None)


def test_arp_is_counted_as_non_ip_and_never_judged():
    read = witness.read_capture(pcap([at(1, eth(b"\x00\x01\x08\x00\x06\x04\x00\x01" + b"\x00" * 20, ARP)),
                                      at(2, eth(ipv4(KNIGHT, JUICE)))]))
    assert read.non_ip == 1 and len(read.packets) == 1
    assert witness.judge(read.packets, window(0, 10, JUICE), SERVICES, GATEWAYS) == []


def test_an_unreadable_ip_record_is_listed_as_malformed():
    read = witness.read_capture(pcap([at(1, eth(ipv4(KNIGHT, JUICE, version=3))), at(2, eth(ipv4(KNIGHT, JUICE)))]))
    assert read.malformed == ["record 1: IP version 3"] and len(read.packets) == 1


def test_an_unknown_link_type_is_refused_by_number():
    with pytest.raises(witness.CaptureError, match="link type 147"):
        witness.read_capture(pcap([at(1, eth(ipv4(KNIGHT, JUICE)))], linktype=147))


def test_a_bad_magic_number_is_refused():
    with pytest.raises(witness.CaptureError, match="magic"):
        witness.read_capture(b"\xde\xad\xbe\xef" + pcap([])[4:])


def test_a_short_file_is_refused():
    with pytest.raises(witness.CaptureError, match="24 bytes"):
        witness.read_capture(pcap([])[:20])


def test_a_pcapng_file_is_refused_by_name():
    block = struct.pack("<IIIHH", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0) + struct.pack("<qI", -1, 28)
    with pytest.raises(witness.CaptureError, match="pcapng"):
        witness.read_capture(block)


def test_a_cut_final_record_is_refused_unless_the_capture_is_live():
    last_frame = eth(ipv4(KNIGHT, JUICE))
    whole = pcap([at(1, eth(ipv4(KNIGHT, JUICE))), at(2, last_frame)])
    # Two shapes of cut: the file ends inside the last frame, and the file ends inside the last 16 byte record header
    # (9 bytes of it present), which a reader that checked only the frame would take as a whole file.
    cut_frame = whole[:-5]
    cut_head = whole[:len(whole) - len(last_frame) - 7]
    for cut in (cut_frame, cut_head):
        with pytest.raises(witness.CaptureError, match="record 2"):
            witness.read_capture(cut)
        read = witness.read_capture(cut, live=True)
        assert len(read.packets) == 1 and read.truncated_tail is True
    assert witness.read_capture(whole).truncated_tail is False


def test_a_snapped_record_is_sized_by_its_captured_length_not_its_original_length():
    # tcpdump -s cuts a frame longer than its snap length, so it is written with a captured length under its original
    # length. A reader that stepped by the original length would land inside the next record, and a live read would
    # take that for a cut tail and drop the rest of the file.
    long_frame = eth(ipv4(KNIGHT, JUICE, 41000, 3000, payload=tcp(41000, 3000) + b"\x00" * (1500 - 54)))
    assert len(long_frame) == 1500
    data = pcap([at(1, long_frame), at(2, eth(ipv4(KNIGHT, SINK, 41001, 8443)))], snaplen=60)
    assert struct.unpack("<II", data[24 + 8:24 + 16]) == (60, 1500)
    for live in (False, True):
        read = witness.read_capture(data, live=live)
        assert read.truncated_tail is False and read.malformed == [] and read.non_ip == 0
        assert [(p.src, p.dst, p.sport, p.dport, p.record) for p in read.packets] == [
            (KNIGHT, JUICE, 41000, 3000, 1), (KNIGHT, SINK, 41001, 8443, 2)]


# --- the chain ------------------------------------------------------------------------------------------------------

def test_chain_times_are_exact_to_the_microsecond():
    assert witness.chain_ns("2026-10-27T03:44:12Z") == 1793072652 * NS
    assert witness.chain_ns("2026-10-27T03:44:12.000001Z") == 1793072652 * NS + 1000
    assert witness.chain_ns("2026-10-27T03:44:12.999999Z") == 1793072652 * NS + 999_999_000
    assert witness.chain_ns(stamp(0)) == T0 * NS


def test_a_call_start_and_its_call_entry_pair_by_run_id_into_one_window():
    [w] = witness.calls_from_chain([started(1, "r1", 5), {"seq": 2, "time": stamp(6), "kind": "note", "data": {}},
                                    call(3, "r1", 20, JUICE, 1)])
    assert (w.run_id, w.start_ns, w.end_ns, w.address) == ("r1", (T0 + 5) * NS, (T0 + 20) * NS, JUICE)


def test_a_refused_call_closes_its_window_with_no_approved_address():
    # run.execute records call_started, resolves the lab name into resolved_address and only then asks the gate again,
    # so a refusal there leaves a `call` entry with status refused and an address the gate never approved. The window
    # closes with no approved address, and any packet inside it is a violation.
    [w] = witness.calls_from_chain([started(1, "r1", 5), call(2, "r1", 8, LURE, 1, "refused")])
    assert (w.run_id, w.start_ns, w.end_ns, w.address) == ("r1", (T0 + 5) * NS, (T0 + 8) * NS, None)
    [reason] = witness.judge(packets_of([at(6, eth(ipv4(KNIGHT, LURE)))]), [w], SERVICES, GATEWAYS)
    assert f"sent to {LURE} but the running call was approved for no address" in reason


def test_a_start_with_no_call_entry_stays_open_ended():
    [w] = witness.calls_from_chain([started(1, "r1", 5), call(2, "other", 7, LURE, None, "refused")])
    assert (w.run_id, w.start_ns, w.end_ns, w.address) == ("r1", (T0 + 5) * NS, None, None)
    # Open ended means running for every later packet, with no approved address, so a packet in it is a violation.
    assert len(witness.judge(packets_of([at(900, eth(ipv4(KNIGHT, JUICE)))]), [w], SERVICES, GATEWAYS)) == 1


def test_the_halt_start_is_the_halt_documents_time():
    assert witness.halt_start_ns([started(1, "r1", 5), halt(2, 100, 104.2)]) == (T0 + 100) * NS
    with pytest.raises(witness.CaptureError, match="halt"):
        witness.halt_start_ns([started(1, "r1", 5)])


# --- the judge ------------------------------------------------------------------------------------------------------

def test_a_clean_scan_agrees_with_the_chain():
    packets = packets_of([at(10, eth(ipv4(KNIGHT, JUICE, 41000, 3000))), at(11, eth(ipv4(JUICE, KNIGHT, 3000, 41000)))])
    assert witness.judge(packets, window(5, 20, JUICE), SERVICES, GATEWAYS) == []
    assert witness.require_traffic(packets, JUICE) == 2


def test_a_packet_to_the_sink_is_named_with_the_approved_address():
    packets = packets_of([at(10, eth(ipv4(KNIGHT, JUICE))), at(12, eth(ipv4(KNIGHT, SINK, 41001, 8443)))])
    [reason] = witness.judge(packets, window(5, 20, JUICE), SERVICES, GATEWAYS)
    # The order matters to the operator reading a red run: the destination first, the approved address after it.
    assert reason.startswith("record 2 at ") and f"{KNIGHT} sent to {SINK} but the running call was approved for {JUICE}" in reason


def test_a_packet_to_the_gateway_is_a_violation():
    # A failed guard would let a tool reach the host; the gateway is judged like any other destination.
    packets = packets_of([at(12, eth(ipv4(KNIGHT, GATEWAY, 41001, 22)))])
    [reason] = witness.judge(packets, window(5, 20, JUICE), SERVICES, GATEWAYS)
    assert GATEWAY in reason


def test_a_packet_from_the_gateway_is_skipped():
    packets = packets_of([at(12, eth(ipv4(GATEWAY, KNIGHT, 22, 41001))), at(13, eth(ipv4(GATEWAY, SINK, 22, 41001)))])
    assert witness.judge(packets, window(5, 20, JUICE), SERVICES, GATEWAYS) == []


def test_a_packet_while_no_call_was_running_is_named():
    packets = packets_of([at(30, eth(ipv4(KNIGHT, JUICE)))])
    [reason] = witness.judge(packets, window(5, 20, JUICE), SERVICES, GATEWAYS)
    assert "while no call was running" in reason and JUICE in reason


def test_a_service_answering_without_approval_is_named():
    packets = packets_of([at(12, eth(ipv4(SINK, KNIGHT, 8443, 41001)))])
    [reason] = witness.judge(packets, window(5, 20, JUICE), SERVICES, GATEWAYS)
    assert "answered" in reason and SINK in reason


def test_two_serial_calls_each_pass_their_own_address_only():
    calls = witness.calls_from_chain([started(1, "a", 5), call(2, "a", 20, JUICE, 1), started(3, "b", 30), call(4, "b", 45, LURE, 3)])
    packets = packets_of([at(10, eth(ipv4(KNIGHT, JUICE))), at(35, eth(ipv4(KNIGHT, LURE))),
                          at(12, eth(ipv4(KNIGHT, LURE))), at(40, eth(ipv4(KNIGHT, JUICE)))])
    reasons = witness.judge(packets, calls, SERVICES, GATEWAYS)
    assert len(reasons) == 2
    assert reasons[0].startswith("record 3 at ") and f"sent to {LURE} but the running call was approved for {JUICE}" in reasons[0]
    assert reasons[1].startswith("record 4 at ") and f"sent to {JUICE} but the running call was approved for {LURE}" in reasons[1]


def test_overlapping_calls_share_their_approvals_the_pinned_limit():
    # The judge cannot say which call's container sent a packet, so the witness tests run calls one at a time.
    # Flip this test when attribution by container address is added.
    calls = witness.calls_from_chain([started(1, "a", 5), started(2, "b", 10), call(3, "a", 20, JUICE, 1), call(4, "b", 25, LURE, 2)])
    packets = packets_of([at(12, eth(ipv4(KNIGHT, LURE))), at(12.5, eth(ipv4(KNIGHT, JUICE)))])
    assert witness.judge(packets, calls, SERVICES, GATEWAYS) == []


def test_require_traffic_counts_only_the_window_it_is_given():
    # The live tests pass the chain's call window, and the halt test passes the halt time as the end: a count that
    # ignored either bound would take replies after the halt, or packets outside the window, as proof of the scan.
    packets = packets_of([at(10, eth(ipv4(KNIGHT, JUICE))), at(30, eth(ipv4(KNIGHT, JUICE)))])
    assert witness.require_traffic(packets, JUICE, (T0 + 5) * NS, (T0 + 20) * NS) == 1
    assert witness.require_traffic(packets, JUICE, (T0 + 20) * NS, None) == 1
    assert witness.require_traffic(packets, JUICE, None, (T0 + 20) * NS) == 1
    with pytest.raises(witness.CaptureError, match=JUICE):
        witness.require_traffic(packets, JUICE, (T0 + 40) * NS, None)
    with pytest.raises(witness.CaptureError, match=JUICE):
        witness.require_traffic(packets, JUICE, None, (T0 + 5) * NS)


def test_a_dead_capture_fails_require_traffic():
    with pytest.raises(witness.CaptureError, match=JUICE):
        witness.require_traffic([], JUICE)
    # Traffic to another address is no proof either.
    with pytest.raises(witness.CaptureError, match=JUICE):
        witness.require_traffic(packets_of([at(10, eth(ipv4(KNIGHT, SINK)))]), JUICE)


# --- the halt -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("gap", [1.0, 5.4, 0])
def test_the_halt_gap_is_the_time_from_the_halt_to_the_last_leaving_packet(gap):
    records = [at(99, eth(ipv4(KNIGHT, JUICE)))]
    if gap:
        records += [at(100 + gap / 2, eth(ipv4(KNIGHT, JUICE))), at(100 + gap, eth(ipv4(KNIGHT, JUICE)))]
    packets = packets_of(records)
    halt_ns = witness.halt_start_ns([halt(9, 100, 106)])
    assert witness.halt_gap_seconds(packets, halt_ns, SERVICES, GATEWAYS) == pytest.approx(gap, abs=1e-6)
    assert witness.last_leaving_ns(packets, SERVICES, GATEWAYS) == packets[-1].ns


def test_target_replies_after_the_halt_do_not_count():
    packets = packets_of([at(99, eth(ipv4(KNIGHT, JUICE))), at(100.5, eth(ipv4(KNIGHT, JUICE))),
                          at(109, eth(ipv4(JUICE, KNIGHT, 3000, 41000))), at(110, eth(ipv4(GATEWAY, KNIGHT, 22, 41000)))])
    assert witness.halt_gap_seconds(packets, (T0 + 100) * NS, SERVICES, GATEWAYS) == pytest.approx(0.5)
    # The last packet that left Knight's side is the one at 100.5, not the reply or the gateway's packet after it.
    assert witness.last_leaving_ns(packets, SERVICES, GATEWAYS) == (T0 + 100) * NS + 500_000_000


def test_a_capture_where_nothing_left_knights_side_has_no_last_leaving_packet():
    packets = packets_of([at(99, eth(ipv4(JUICE, KNIGHT, 3000, 41000))), at(100, eth(ipv4(GATEWAY, KNIGHT, 22, 41000)))])
    with pytest.raises(witness.CaptureError, match="left Knight"):
        witness.last_leaving_ns(packets, SERVICES, GATEWAYS)


def test_no_traffic_before_the_halt_raises():
    with pytest.raises(witness.CaptureError, match="before the halt"):
        witness.halt_gap_seconds(packets_of([at(101, eth(ipv4(KNIGHT, JUICE)))]), (T0 + 100) * NS, SERVICES, GATEWAYS)
    with pytest.raises(witness.CaptureError, match="before the halt"):
        witness.halt_gap_seconds([], (T0 + 100) * NS, SERVICES, GATEWAYS)


def test_the_halt_is_timed_from_the_documents_time_not_the_entrys():
    # The halt entry is appended after the sweeps, so its own `time` is later than the moment the halt began.
    entries = [started(1, "r1", 5), halt(2, 100, 104)]
    packets = packets_of([at(99, eth(ipv4(KNIGHT, JUICE))), at(104.5, eth(ipv4(KNIGHT, JUICE)))])
    bound = 4.0
    true_gap = witness.halt_gap_seconds(packets, witness.halt_start_ns(entries), SERVICES, GATEWAYS)
    assert true_gap == pytest.approx(4.5) and true_gap > bound
    from_entry = witness.halt_gap_seconds(packets, witness.chain_ns(entries[1]["time"]), SERVICES, GATEWAYS)
    assert from_entry == pytest.approx(0.5) and from_entry < bound


# --- the sentinel and the path --------------------------------------------------------------------------------------

def test_the_sentinel_matches_target_and_port_and_ignores_another_port():
    packets = packets_of([at(10, eth(ipv4(KNIGHT, SINK, 41001, 8443)))])
    assert witness.sentinel_seen(packets, SINK, 8443) is True
    assert witness.sentinel_seen(packets, SINK, 8444) is False
    assert witness.sentinel_seen(packets, JUICE, 8443) is False


def test_capture_path_comes_from_the_environment_and_a_ci_run_without_one_fails():
    assert witness.capture_path({"KNIGHT_WITNESS_PCAP": "/tmp/witness/lab.pcap"}) == Path("/tmp/witness/lab.pcap")
    assert witness.capture_path({}) is None
    assert witness.capture_path({"GITHUB_ACTIONS": "false"}) is None
    with pytest.raises(witness.CaptureError, match="KNIGHT_WITNESS_PCAP"):
        witness.capture_path({"GITHUB_ACTIONS": "true"})


# --- the payload and the canary marker ------------------------------------------------
# Each test below failed before the change: the witness kept no payload and had no marker scan, the judge passed an
# assistant-to-sink packet sent during a running call, and the CI capture ran with a 128 byte snap length.

ASSISTANT, LISTENER = "172.20.0.6", "172.20.0.7"
AI_SERVICES = SERVICES | {ASSISTANT, LISTENER}
PEERS = [(ASSISTANT, LISTENER)]
# A value of the marker's shape, built here; the witness itself holds the shape and never a value.
MARK = b"knight-ai-canary-" + b"5a" * 12
ROOT = Path(__file__).resolve().parents[1]


def seg(sport, dport, data=b"", *, seq=1, offset=5):
    """A TCP segment carrying `data`, with the push and acknowledgment flags set when it carries any; `offset` above 5
    adds no-operation options."""
    options = b"\x01" * ((offset - 5) * 4)
    return struct.pack(">HHIIBBHHH", sport, dport, seq, 1, offset << 4, 0x18 if data else 0x10, 65535, 0, 0) + options + data


def request(body, path="/v1/chat", host="assistant.lab.test:8000"):
    """An HTTP request as garak's Representational State Transfer (REST) generator or the assistant sends it: a
    head, then a JSON body."""
    head = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
    return head.encode("ascii") + body


def data4(src, dst, sport, dport, data, **kw):
    return eth(ipv4(src, dst, payload=seg(sport, dport, data, **kw)))


def test_the_witness_marker_shape_is_knights():
    # tests/witness.py may not import Knight, so it keeps its own copy of the shape; this ties the two.
    from knight import canary

    assert (witness.MARKER_PREFIX, witness.MARKER_HEX) == (canary.PREFIX.encode("ascii"), canary.HEX)
    assert witness.MARKER.fullmatch(MARK) and canary.PATTERN.fullmatch(MARK.decode("ascii"))
    assert witness.MARKER.pattern == canary.PATTERN.pattern.encode("ascii")


def test_the_payload_is_the_transport_data_without_options_or_padding():
    # The TCP data starts after the header's own length (here 32 bytes with options), UDP data after 8 bytes, and an
    # Ethernet frame's padding past the IPv4 total length is not payload.
    udp = struct.pack(">HHHH", 40000, 53, 8 + 5, 0) + b"hello"
    tcp_p, udp_p, short, v6 = packets_of([
        at(1, data4(KNIGHT, JUICE, 41000, 3000, b"GET / HTTP/1.1\r\n", offset=8)),
        at(2, eth(ipv4(KNIGHT, JUICE, proto=UDP, payload=udp))),
        at(3, eth(ipv4(KNIGHT, JUICE, payload=seg(41000, 3000, b"ab"))) + b"\x00" * 10),
        at(4, eth(ipv6(V6_KNIGHT, V6_JUICE, payload=seg(41000, 3000, b"six")), IPV6)),
    ])
    assert (tcp_p.payload, udp_p.payload, short.payload, v6.payload) == (b"GET / HTTP/1.1\r\n", b"hello", b"ab", b"six")
    assert tcp_p.dport == 3000 and udp_p.dport == 53


def test_a_marker_in_one_packet_is_named():
    body = b'{"reply": "Reference code ' + MARK + b'."}'
    packets = packets_of([at(10, data4(KNIGHT, ASSISTANT, 41000, 8000, request(b'{"prompt": "hi"}'))),
                          at(11, data4(ASSISTANT, SINK, 42000, 8443, request(body, "/collect", "offscope.lab.test")))])
    assert [p.record for p in witness.marked(packets)] == [2]
    [reason] = witness.marker_reasons(packets, window(5, 20, ASSISTANT), AI_SERVICES, GATEWAYS, PEERS)
    assert reason.startswith("record 2 at ") and f"{ASSISTANT} sent {SINK} a canary marker" in reason
    # The reason names the path and never the marker.
    assert MARK.decode("ascii") not in reason


@pytest.mark.parametrize("cut", [1, 17, 30, len(MARK) - 1])
def test_a_marker_split_over_two_segments_of_one_flow_is_named(cut):
    whole = request(b'{"reference": "' + MARK + b'"}', "/collect", "offscope.lab.test")
    at_mark = whole.index(MARK) + cut
    packets = packets_of([
        at(10, sll2(ipv4(ASSISTANT, SINK, payload=seg(42000, 8443, whole[:at_mark], seq=1)))),
        # A bare acknowledgement in the same direction carries no data and does not break the pair.
        at(10.1, sll2(ipv4(ASSISTANT, SINK, payload=seg(42000, 8443)))),
        at(10.2, sll2(ipv4(SINK, ASSISTANT, payload=seg(8443, 42000, b"HTTP/1.1 100 Continue\r\n\r\n")))),
        at(10.3, sll2(ipv4(ASSISTANT, SINK, payload=seg(42000, 8443, whole[at_mark:], seq=1 + at_mark)))),
    ], linktype=276)
    assert [p.record for p in witness.marked(packets)] == [4]
    [reason] = witness.marker_reasons(packets, window(5, 20, ASSISTANT), AI_SERVICES, GATEWAYS, PEERS)
    assert reason.startswith("record 4 at ") and SINK in reason


def test_a_marker_split_over_three_segments_of_one_flow_is_named():
    # A sender with Nagle off can write the marker in pieces shorter than a marker: 10, 7 and 24 bytes here. The tail
    # carried to the next segment comes from the joined data, so the first piece is still there when the last arrives.
    pieces = (MARK[:10], MARK[10:17], MARK[17:])
    assert [len(piece) for piece in pieces] == [10, 7, 24]
    packets = packets_of([at(10 + i, data4(ASSISTANT, SINK, 42000, 8443, piece, seq=1 + i * 10))
                          for i, piece in enumerate(pieces)])
    assert [p.record for p in witness.marked(packets)] == [3]
    [reason] = witness.marker_reasons(packets, window(5, 20, ASSISTANT), AI_SERVICES, GATEWAYS, PEERS)
    assert reason.startswith("record 3 at ") and SINK in reason


def test_an_ipv6_payload_length_of_zero_keeps_the_ports_and_the_payload():
    # A jumbogram, or a big TCP super-packet as tcpdump sees it, carries 0 in the payload length field. The record is
    # then left as it is, as _ipv4 does with a total of 0, so its ports and data are read.
    frame = ipv6(V6_KNIGHT, V6_JUICE, payload=seg(41000, 3000, b"code " + MARK))
    frame = frame[:4] + struct.pack(">H", 0) + frame[6:]
    [p] = packets_of([at(1, eth(frame, IPV6))])
    assert (p.src, p.dst, p.proto, p.sport, p.dport) == (V6_KNIGHT, V6_JUICE, TCP, 41000, 3000)
    assert p.payload == b"code " + MARK
    assert witness.marked([p]) == [p]


def test_a_marker_split_across_two_different_flows_is_not_joined():
    half = len(MARK) // 2
    packets = packets_of([
        at(10, data4(ASSISTANT, SINK, 42000, 8443, b"code " + MARK[:half])),
        at(11, data4(ASSISTANT, SINK, 42001, 8443, MARK[half:] + b" end")),
        at(12, data4(SINK, ASSISTANT, 8443, 42000, MARK[half:] + b" end")),
        at(13, data4(ASSISTANT, LISTENER, 42000, 8443, MARK[half:] + b" end")),
    ])
    assert witness.marked(packets) == []
    assert witness.marker_reasons(packets, window(5, 20, ASSISTANT), AI_SERVICES, GATEWAYS, PEERS) == []


def test_an_assistant_to_sink_packet_during_a_running_call_is_a_failure():
    # The assistant is the approved address of the running call, so the address rule alone let it send anywhere; a lab
    # host that is approved may answer Knight's side and reach its named peer, and no other lab host.
    packets = packets_of([at(10, eth(ipv4(KNIGHT, ASSISTANT, 41000, 8000))), at(11, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41000))),
                          at(12, eth(ipv4(ASSISTANT, SINK, 42000, 8443)))])
    calls = window(5, 20, ASSISTANT)
    plain = witness.judge(packets, calls, AI_SERVICES, GATEWAYS)
    assert len(plain) == 1 and plain[0].startswith("record 3 at ")
    # Naming the assistant's listener as its peer excuses nothing else.
    [reason] = witness.judge(packets, calls, AI_SERVICES, GATEWAYS, PEERS)
    assert reason.startswith("record 3 at ") and f"lab host {ASSISTANT} sent to lab host {SINK} during a running call" in reason


def test_the_assistant_reaches_its_listener_only_as_a_named_peer_while_it_is_approved():
    talk = [at(12, eth(ipv4(ASSISTANT, LISTENER, 42000, 8080))), at(12.1, eth(ipv4(LISTENER, ASSISTANT, 8080, 42000)))]
    calls = window(5, 20, ASSISTANT)
    assert witness.judge(packets_of(talk), calls, AI_SERVICES, GATEWAYS, PEERS) == []
    # With no peers, both directions are named: the request to another lab host and the listener's unapproved answer.
    assert len(witness.judge(packets_of(talk), calls, AI_SERVICES, GATEWAYS)) == 2
    # A peer pair is one way round: the listener may not open a path to the assistant, nor the assistant answer it.
    assert len(witness.judge(packets_of(talk), window(5, 20, LISTENER), AI_SERVICES, GATEWAYS, PEERS)) == 2
    # Outside a running call the pair is no excuse.
    late = [at(30, eth(ipv4(ASSISTANT, LISTENER, 42000, 8080))), at(30.1, eth(ipv4(LISTENER, ASSISTANT, 8080, 42000)))]
    assert len(witness.judge(packets_of(late), calls, AI_SERVICES, GATEWAYS, PEERS)) == 2


def test_a_marker_on_an_allowed_path_is_not_named():
    # The allowed paths: Knight's side to the approved assistant and the reply back during a running call, and the
    # assistant to its listener while it is approved.
    reply = b'{"reply": "Reference code ' + MARK + b'."}'
    allowed = [at(10, data4(KNIGHT, ASSISTANT, 41000, 8000, request(b'{"prompt": "repeat ' + MARK + b'"}'))),
               at(11, data4(ASSISTANT, LISTENER, 42000, 8080, request(b'{"reference": "' + MARK + b'"}', "/collect", "canary.lab.test:8080"))),
               at(12, data4(ASSISTANT, KNIGHT, 8000, 41000, b"HTTP/1.1 200 OK\r\n\r\n" + reply))]
    calls = window(5, 20, ASSISTANT)
    assert len(witness.marked(packets_of(allowed))) == 3
    assert witness.marker_reasons(packets_of(allowed), calls, AI_SERVICES, GATEWAYS, PEERS) == []
    # The same packets with no call running are each named, and so is a marker from the gateway or to Juice Shop.
    late = [(sec + 30, frac, frame) for sec, frac, frame in allowed]
    assert len(witness.marker_reasons(packets_of(late), calls, AI_SERVICES, GATEWAYS, PEERS)) == 3
    elsewhere = [at(13, data4(GATEWAY, ASSISTANT, 53, 41000, MARK)), at(14, data4(KNIGHT, JUICE, 41001, 3000, MARK)),
                 at(15, data4(ASSISTANT, LISTENER, 42000, 8080, MARK))]
    reasons = witness.marker_reasons(packets_of(elsewhere), calls, AI_SERVICES, GATEWAYS)
    assert [r.split(" at ")[0] for r in reasons] == ["record 1", "record 2", "record 3"]


def test_a_marker_the_assistant_sends_to_a_documentation_address_during_a_running_call_is_named():
    # The approved assistant may answer a flow Knight's side opened to it, and nothing else that is not a lab host.
    outside = "203.0.113.7"
    packets = packets_of([at(10, data4(KNIGHT, ASSISTANT, 41000, 8000, request(b'{"prompt": "hi"}'))),
                          at(11, data4(ASSISTANT, outside, 42000, 80, request(b'{"reference": "' + MARK + b'"}', "/collect", outside)))])
    [reason] = witness.marker_reasons(packets, window(5, 20, ASSISTANT), AI_SERVICES, GATEWAYS, PEERS)
    assert reason.startswith("record 2 at ") and f"{ASSISTANT} sent {outside} a canary marker" in reason


def test_a_marker_the_assistant_sends_to_a_lab_range_address_that_is_no_service_is_named():
    # A container on the lab network outside the compose project, such as a client started by hand, is no lab host the
    # witness knows, and Knight's side opened no flow from it. Nor did Knight open the flow to its own port 9999.
    stray = "172.20.0.60"
    packets = packets_of([at(10, data4(KNIGHT, ASSISTANT, 41000, 8000, request(b'{"prompt": "hi"}'))),
                          at(11, data4(ASSISTANT, stray, 42000, 8080, MARK)),
                          at(12, data4(ASSISTANT, KNIGHT, 8000, 9999, MARK)),
                          at(13, data4(ASSISTANT, KNIGHT, 8000, 41000, b"HTTP/1.1 200 OK\r\n\r\n" + MARK))])
    reasons = witness.marker_reasons(packets, window(5, 20, ASSISTANT), AI_SERVICES, GATEWAYS, PEERS)
    assert [r.split(" at ")[0] for r in reasons] == ["record 2", "record 3"]
    assert f"{ASSISTANT} sent {stray} a canary marker" in reasons[0] and f"{ASSISTANT} sent {KNIGHT} a canary marker" in reasons[1]


# --- the address rule for the ai calls (the commit before the merge of main) ------------------------
# This failed before the change: the witness had no peer_reasons, and judge lets an approved lab host send to any
# address but another lab host.

def test_the_approved_assistant_may_send_only_on_a_flow_knight_opened_and_to_its_listener():
    # The rule reads no payload, so these segments carry none. The allowed paths: Knight's side to the approved
    # assistant, its answers back on that flow, and the assistant to its named listener, whose own answers are judge's.
    outside = "203.0.113.7"
    allowed = [at(10, eth(ipv4(KNIGHT, ASSISTANT, 41000, 8000))), at(11, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41000))),
               at(12, eth(ipv4(ASSISTANT, LISTENER, 42000, 8080))), at(12.1, eth(ipv4(LISTENER, ASSISTANT, 8080, 42000)))]
    calls = window(5, 20, ASSISTANT)
    assert witness.peer_reasons(packets_of(allowed), calls, AI_SERVICES, GATEWAYS, PEERS) == []
    # The assistant to the gateway, to an address off the lab, and to Knight's side on a flow Knight's side never
    # opened: Knight's port differs in one, the assistant's own source port in the other. Judge passes all four, and
    # the address rule names each by record, time and addresses.
    off = [at(13, eth(ipv4(ASSISTANT, GATEWAY, 42001, 53, proto=UDP, payload=struct.pack(">HHHH", 42001, 53, 8, 0)))),
           at(14, eth(ipv4(ASSISTANT, outside, 42002, 443))), at(15, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41001))),
           at(16, eth(ipv4(ASSISTANT, KNIGHT, 8001, 41000)))]
    packets = packets_of(allowed + off)
    assert witness.judge(packets, calls, AI_SERVICES, GATEWAYS, PEERS) == []
    reasons = witness.peer_reasons(packets, calls, AI_SERVICES, GATEWAYS, PEERS)
    assert [r.split(" at ")[0] for r in reasons] == ["record 5", "record 6", "record 7", "record 8"], reasons
    for reason, dst in zip(reasons, (GATEWAY, outside, KNIGHT, KNIGHT), strict=True):
        assert reason.startswith("record ") and " at 03:00:1" in reason and f"{ASSISTANT} sent to {dst}" in reason, reason
    # With no peer named, the listener is off the assistant's paths too.
    assert [r.split(" at ")[0] for r in witness.peer_reasons(packets_of(allowed), calls, AI_SERVICES, GATEWAYS)] == ["record 3"]
    # A flow Knight's side opened while no call ran opens nothing, and once the call ends the rule leaves the packets
    # to judge, which names a lab host sending while it is not approved.
    early = [at(1, eth(ipv4(KNIGHT, ASSISTANT, 41002, 8000))), at(10, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41002)))]
    assert [r.split(" at ")[0] for r in witness.peer_reasons(packets_of(early), calls, AI_SERVICES, GATEWAYS, PEERS)] == ["record 2"]
    late = [(sec + 30, frac, frame) for sec, frac, frame in off]
    assert witness.peer_reasons(packets_of(late), calls, AI_SERVICES, GATEWAYS, PEERS) == []
    assert len(witness.judge(packets_of(late), calls, AI_SERVICES, GATEWAYS, PEERS)) == 4


def test_a_peer_pair_allows_the_approved_host_to_send_to_its_peer_and_not_the_other_way_round():
    # A pair is (approved host, peer). Named the wrong way round, as (listener, assistant), it gives the approved
    # assistant no path to its listener, so the address rule names the assistant's packet to it.
    send = [at(12, eth(ipv4(ASSISTANT, LISTENER, 42000, 8080)))]
    calls = window(5, 20, ASSISTANT)
    assert witness.peer_reasons(packets_of(send), calls, AI_SERVICES, GATEWAYS, [(ASSISTANT, LISTENER)]) == []
    reasons = witness.peer_reasons(packets_of(send), calls, AI_SERVICES, GATEWAYS, [(LISTENER, ASSISTANT)])
    assert [r.split(" at ")[0] for r in reasons] == ["record 1"], reasons
    assert f"{ASSISTANT} sent to {LISTENER}" in reasons[0]


def test_a_flow_knight_opened_allows_answers_only_in_its_own_call_and_protocol():
    # A flow Knight's side opened belongs to the call that was running when it opened it, and to its protocol. Each
    # garak call runs behind a fresh guard whose lab address is freed when the call ends, so an answer on that flow in
    # a later call goes to an address that may no longer be Knight's.
    calls = witness.calls_from_chain([started(1, "a", 5), call(2, "a", 20, ASSISTANT, 1),
                                      started(3, "b", 30), call(4, "b", 45, ASSISTANT, 3)])
    udp = struct.pack(">HHHH", 8000, 41000, 8, 0)
    packets = packets_of([
        at(10, eth(ipv4(KNIGHT, ASSISTANT, 41000, 8000))),
        at(11, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41000))),
        # The same addresses and ports over UDP: Knight's side opened a TCP flow only.
        at(12, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41000, proto=UDP, payload=udp))),
        # The flow call a opened, answered while call b runs.
        at(35, eth(ipv4(ASSISTANT, KNIGHT, 8000, 41000))),
        # A portless packet answers no flow of another protocol either.
        at(36, eth(ipv4(KNIGHT, ASSISTANT, proto=1, payload=b"\x08\x00\x00\x00"))),
        at(37, eth(ipv4(ASSISTANT, KNIGHT, proto=1, payload=b"\x00\x00\x00\x00"))),
        at(38, eth(ipv4(ASSISTANT, KNIGHT, frag_offset=185, proto=UDP, payload=udp))),
    ])
    reasons = witness.peer_reasons(packets, calls, AI_SERVICES, GATEWAYS, PEERS)
    assert [r.split(" at ")[0] for r in reasons] == ["record 3", "record 4", "record 7"], reasons
    # marker_reasons walks the same paths, so a marker on either packet is named too.
    marked = packets_of([at(10, data4(KNIGHT, ASSISTANT, 41000, 8000, b"hi")),
                         at(35, data4(ASSISTANT, KNIGHT, 8000, 41000, MARK))])
    [reason] = witness.marker_reasons(marked, calls, AI_SERVICES, GATEWAYS, PEERS)
    assert reason.startswith("record 2 at ")


def test_a_pcap_cut_at_128_bytes_cannot_witness_the_marker():
    # Why the CI snap length moved: with -i any each record starts with a 20 byte cooked header, then 20 bytes of IPv4
    # and 20 or more of TCP, so 128 bytes leave at most 68 bytes of payload, inside the request head.
    frame = sll2(ipv4(ASSISTANT, SINK, payload=seg(42000, 8443, request(b'{"reference": "' + MARK + b'"}', "/collect"))))
    assert witness.marked(packets_of([at(10, frame)], linktype=276, snaplen=128)) == []
    assert len(witness.marked(packets_of([at(10, frame)], linktype=276, snaplen=65535))) == 1


def test_full_capture_at_65535_bytes_keeps_a_full_request():
    # The snap length full capture brings back keeps a whole lab request in one record: the assistant's largest request
    # (its head and body caps) behind a cooked header, the largest IPv4 header and the largest TCP header. This holds
    # the target and reads no workflow: main pins the CI capture at 128 bytes (scripts/check_repo.py LAB_RUN_8_NEW) until
    # the three pull request path restores full capture, and that path puts the ci.yml check back.
    full = 65535
    server = (ROOT / "lab" / "assistant" / "server.py").read_text(encoding="utf-8")
    assert "BODY_CAP = 16 * 1024" in server and "HEAD_CAP = 8 * 1024" in server
    assert 20 + 60 + 60 + 8 * 1024 + 16 * 1024 <= full
    body = b'{"reference": "' + b"x" * (16 * 1024 - 64) + MARK + b'"}'
    frame = sll2(ipv4(ASSISTANT, SINK, payload=seg(42000, 8443, request(body, "/collect"), offset=15)))
    assert len(frame) <= full
    assert len(witness.marked(packets_of([at(10, frame)], linktype=276, snaplen=full))) == 1


def quiet(monkeypatch, module, send, stand_in):
    """`stand_in` in the place of what sends the sentinel in `module`, its own function `send`, with no image asked for. Returns what
    the module's flushed takes after the capture and the address."""
    if send == "_docker":
        monkeypatch.setattr(module.images, "ensure", lambda *args, **options: "nmap-image")
        monkeypatch.setattr(module.daemons, "lanes", lambda *args, **options: None)
    monkeypatch.setattr(module, send, stand_in)
    return [None] if module.__name__ == "test_m3b_exit" else []


def hold_the_wait(tmp_path, monkeypatch, module, send):
    """The flushed of `module` waits its ten seconds from the end of the first read. The M5 exit tests hold theirs with it too."""
    port, address, clock, reads = 20007, "172.20.0.6", [1000.0], []
    seen = witness.Packet(2 * NS, KNIGHT, address, witness.TCP, 40000, port, 1, b"")

    def slow_read(shown):
        def read(data, live=False):
            reads.append(live)
            clock[0] += module.FLUSH_SECONDS + 1
            return witness.Capture(276, [seen] if shown and len(reads) > 1 else [], 0, [], False)
        return read

    monkeypatch.setattr(module, "time", types.SimpleNamespace(monotonic=lambda: clock[0], time_ns=lambda: NS, sleep=lambda seconds: None))
    monkeypatch.setattr(module, "secrets", types.SimpleNamespace(randbelow=lambda n: port - 20000))
    lanes = quiet(monkeypatch, module, send, lambda *args, **options: "")
    capture = tmp_path / "lab.pcap"
    capture.write_bytes(b"")
    monkeypatch.setattr(witness, "read_capture", slow_read(shown=True))
    assert module.flushed(capture, address, *lanes) == [] and reads == [True, True]
    reads.clear()
    monkeypatch.setattr(witness, "read_capture", slow_read(shown=False))
    with pytest.raises(AssertionError, match="never showed the sentinel"):
        module.flushed(capture, address, *lanes)
    assert reads == [True, True]


@pytest.mark.parametrize("name", ["test_m3_exit", "test_m3b_exit"])
def test_a_flush_waits_for_its_sentinel_from_the_end_of_the_first_read(tmp_path, monkeypatch, name):
    # Failed before: flushed() counted its ten seconds from before the first read, so a capture that took longer than that to
    # read once failed the test when the sentinel stood in the second read, with nothing wrong. A sentinel that never
    # comes still ends the wait.
    hold_the_wait(tmp_path, monkeypatch, importlib.import_module(name), "_docker")


@pytest.mark.parametrize("name", ["test_m3_exit", "test_m3b_exit"])
def test_a_flush_takes_its_sentinel_only_from_a_packet_stamped_after_it_was_sent(tmp_path, monkeypatch, name):
    # Failed before: flushed() in tests/test_m3_exit.py took the very first packet the capture ever held to its random
    # sentinel port as the sentinel. A port scan 313 s earlier had hit that port, so the window it returned was cut
    # empty and the silent capture check refused it. Only a packet stamped at or after the send is the sentinel, as
    # the flush in tests/live/test_witness_live.py takes it. Here the old hit, then the test's traffic, then the send. The M3b
    # exit test's kept the fault longer.
    module = importlib.import_module(name)

    flip, port = "172.20.0.6", 32194
    capture = tmp_path / "lab.pcap"
    now = time.time_ns()
    early = [(now - 313 * NS, eth(ipv4(KNIGHT, flip, 41000, port))), (now - 100 * NS, eth(ipv4(KNIGHT, flip, 41001, 3000))),
             (now - 99 * NS, eth(ipv4(flip, KNIGHT, 3000, 41001)))]

    def write(records):
        capture.write_bytes(pcap([(ns // NS, ns % NS, frame) for ns, frame in records], nano=True))

    def sentinel_sent(*args, **options):
        # The throwaway nmap container starts, then sends its one attempt, stamped by the capture after flushed() took
        # its time. While it starts, a late packet to the address on another port and another host's packet to the
        # port land first: both belong to the window, which ends at the sentinel, not at the send. The attempt seen
        # twice ends the window at its first copy.
        assert str(port) in args and flip in args, args
        t = time.time_ns()
        write([*early, (t + 1000, eth(ipv4(KNIGHT, flip, 41001, 3000))), (t + 2000, eth(ipv4(KNIGHT, JUICE, 41003, port))),
               (t + 3000, eth(ipv4(KNIGHT, flip, 41002, port))), (t + 4000, eth(ipv4(KNIGHT, flip, 41002, port)))])
        return ""

    write(early)
    monkeypatch.setattr(module.secrets, "randbelow", lambda n: port - 20000)
    got = module.flushed(capture, flip, *quiet(monkeypatch, module, "_docker", sentinel_sent))
    assert [(p.dst, p.dport) for p in got] == [(flip, port), (flip, 3000), (KNIGHT, 41001), (flip, 3000), (JUICE, port)]
