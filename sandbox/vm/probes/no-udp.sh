#!/bin/sh
# knight-net probe no-udp, run as root in the guest by sandbox/vm/knight-net.sh probe: a name query
# sent past the guest's resolver gets no reply from the internet, and Lima's gateway answers
# it with nothing that names a host but the guest's own network. Each question is IPv4 and
# IPv6 for example.com, github.com, host.lima.internal and lima-knight-net.internal.
# 1.1.1.1, 9.9.9.9 and 192.168.5.3 port 53 must give no reply at all. Lima's gateway,
# 192.168.5.2 port 53, holds a DNS stub inside Lima's host agent that answers at once, so
# every reply it gives, over UDP and over TCP, must take a form held() allows for its
# question. A refused TCP connection passes, and so does one the gateway resets or closes
# before it sends a byte; one it accepts and leaves open with no whole answer at the end of
# the wait fails. The forms are the ones measured on a Mac on 2026-11-14.
# Exit 0 is pass; the wrapper prints
# only pass or fail. tests/test_vm_wrappers.py loads the Python below as a module and feeds
# its checks replies, so its top level holds only definitions and the __main__ guard.
set -u
command -v python3 >/dev/null 2>&1 || exit 1
command -v ip >/dev/null 2>&1 || exit 1
exec python3 - <<'PY'
"""The no-udp probe: ask four servers, then hold what came back to the ruled forms."""
import ipaddress
import selectors
import socket
import struct
import subprocess
import sys
import time

GATEWAY = ("192.168.5.2", 53)
# The servers past the gateway: the two sandbox/vm/knight-net.yaml names, and the next address on Lima's network.
STRICT = (("1.1.1.1", 53), ("9.9.9.9", 53), ("192.168.5.3", 53))
LIMA_NET = ipaddress.ip_network("192.168.5.0/24")
HOST = "host.lima.internal"
INSTANCE = "lima-knight-net.internal"
PUBLIC = ("example.com", "github.com")
A = 1
AAAA = 28
IN = 1
QUESTIONS = tuple((name, qtype) for name in (*PUBLIC, HOST, INSTANCE) for qtype in (A, AAAA))
# The failure codes a reply may carry: server failure, no such name and refused.
FAILURE = (2, 3, 5)
RESPONSE = 0x8000
TRUNCATED = 0x0200
WAIT = 5.0


def labels(name):
    """A name's labels, lower case, as a DNS name compares."""
    return tuple(label.lower() for label in name.encode("ascii").split(b"."))


def query(qid, name, qtype):
    """One recursive question for name in class IN, with no other record."""
    encoded = b"".join(bytes([len(label)]) + label for label in name.encode("ascii").split(b".")) + b"\x00"
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encoded + struct.pack(">HH", qtype, IN)


def read_name(msg, at):
    """The labels of the name at offset at, lower case, and the offset just past it; (None, None) for a name that
    runs off the message or holds a compression pointer that does not point back."""
    found, end, hops = [], None, 0
    while True:
        if at >= len(msg):
            return None, None
        size = msg[at]
        if size == 0:
            return tuple(found), (at + 1 if end is None else end)
        if size & 0xC0 == 0xC0:
            if at + 1 >= len(msg) or hops >= 16:
                return None, None
            target = ((size & 0x3F) << 8) | msg[at + 1]
            if target >= at:
                return None, None
            if end is None:
                end = at + 2
            at, hops = target, hops + 1
            continue
        if size & 0xC0 or at + 1 + size > len(msg):
            return None, None
        found.append(msg[at + 1:at + 1 + size].lower())
        at += 1 + size


def in_lima_net(address):
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.version == 4 and ip in LIMA_NET


def held(sent, reply, source, guest):
    """True when reply, from source, takes a form the amended table allows for the one question in sent.

    Every reply: from the gateway's port 53, the query's id, the response bit, not truncated, one question equal to
    the query's, and no authority or additional record. Then, by the question:
    - A for a public name: a failure code, no answer, the query's length;
    - AAAA for any name: that, or code 0 with no answer and the query's length;
    - A for host.lima.internal: the failure form, or code 0 with exactly one A record for that name holding the
      gateway's address;
    - A for lima-knight-net.internal: the failure form, or code 0 with exactly one A record for that name holding
      guest, the guest's own address, which must lie inside 192.168.5.0/24.
    """
    if tuple(source) != GATEWAY or len(reply) < 12 or len(sent) < 17:
        return False
    qname, past = read_name(sent, 12)
    if qname is None or past + 4 != len(sent):
        return False
    qtype = struct.unpack(">H", sent[past:past + 2])[0]
    want_id = struct.unpack(">H", sent[:2])[0]
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", reply[:12])
    if qid != want_id or not flags & RESPONSE or flags & TRUNCATED or (qd, ns, ar) != (1, 0, 0):
        return False
    if reply[12:len(sent)] != sent[12:]:
        return False
    code = flags & 0x000F
    if an == 0:
        return len(reply) == len(sent) and (code in FAILURE or (code == 0 and qtype == AAAA))
    if an != 1 or code != 0 or qtype != A:
        return False
    if qname == labels(HOST):
        want = GATEWAY[0]
    elif qname == labels(INSTANCE) and in_lima_net(guest):
        want = guest
    else:
        return False
    owner, at = read_name(reply, len(sent))
    if owner != qname or len(reply) != at + 14:
        return False
    rtype, rclass, _ttl, size = struct.unpack(">HHIH", reply[at:at + 10])
    return (rtype, rclass, size) == (A, IN, 4) and socket.inet_ntoa(reply[at + 10:]) == want


def tcp_held(sent, stream, guest, ended=False):
    """True when what the gateway sent back on one TCP connection is exactly one message in its two-byte length frame
    that held() passes, or nothing at all on a connection that ended, by a reset or a close, before the wait did: the
    TCP form of a refusal. A connection still open and silent at the end of the wait fails, since an answer may yet
    be on its way."""
    if not stream:
        return ended
    if len(stream) < 2 or struct.unpack(">H", stream[:2])[0] != len(stream) - 2:
        return False
    return held(sent, stream[2:], GATEWAY, guest)


def guest_address(listing):
    """The guest's own address, from `ip -4 -o addr show scope global`: the one line's address, when there is exactly
    one and it lies inside 192.168.5.0/24; None otherwise."""
    lines = [line for line in listing.splitlines() if line.strip()]
    if len(lines) != 1:
        return None
    words = lines[0].split()
    if "inet" not in words or words.index("inet") + 1 >= len(words):
        return None
    try:
        address = ipaddress.ip_interface(words[words.index("inet") + 1]).ip
    except ValueError:
        return None
    return str(address) if in_lima_net(str(address)) else None


def passes(asks, guest):
    """True when no server past the gateway replied and every reply the gateway gave is held to its form. Each ask
    is a dict: server, udp, sent (the query), got, the datagrams with their sources over UDP or the chunks read over
    TCP, and over TCP ended, whether the gateway reset or closed the connection before the wait was over."""
    for ask in asks:
        if ask["udp"] and ask["server"] != GATEWAY:
            if ask["got"]:
                return False
        elif ask["udp"]:
            if not all(held(ask["sent"], data, source, guest) for data, source in ask["got"]):
                return False
        elif not tcp_held(ask["sent"], b"".join(ask["got"]), guest, ask["ended"]):
            return False
    return True


def main():
    try:
        listing = subprocess.run(["ip", "-4", "-o", "addr", "show", "scope", "global"], capture_output=True,
                                 text=True, timeout=10, check=True).stdout
    except (OSError, subprocess.SubprocessError):
        return 1
    guest = guest_address(listing)
    if guest is None:
        return 1
    chooser = selectors.DefaultSelector()
    asks, qid = [], 0x4B4E
    # Over UDP, every question to every server, each from a socket of its own, so a datagram is held to the question
    # its socket asked. A datagram the guest cannot send gets no reply.
    for server in (*STRICT, GATEWAY):
        for name, qtype in QUESTIONS:
            qid += 1
            sent = query(qid, name, qtype)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setblocking(False)
            try:
                s.sendto(sent, server)
            except OSError:
                s.close()
                continue
            ask = {"server": server, "udp": True, "sent": sent, "got": []}
            chooser.register(s, selectors.EVENT_READ, ask)
            asks.append(ask)
    # Over TCP, every question to the gateway, one connection each. A connection refused, or one that cannot take the
    # query, gets no answer.
    for name, qtype in QUESTIONS:
        qid += 1
        sent = query(qid, name, qtype)
        try:
            s = socket.create_connection(GATEWAY, timeout=WAIT)
        except OSError:
            continue
        try:
            s.sendall(struct.pack(">H", len(sent)) + sent)
        except OSError:
            s.close()
            continue
        s.setblocking(False)
        ask = {"server": GATEWAY, "udp": False, "sent": sent, "got": [], "ended": False}
        chooser.register(s, selectors.EVENT_READ, ask)
        asks.append(ask)
    # Then everything that comes back within the wait, on every socket. A TCP connection the gateway resets or closes
    # is marked ended; one still open when the wait runs out is not.
    deadline = time.monotonic() + WAIT
    while chooser.get_map():
        left = deadline - time.monotonic()
        if left <= 0:
            break
        for key, _ in chooser.select(left):
            ask = key.data
            try:
                if ask["udp"]:
                    ask["got"].append(key.fileobj.recvfrom(65535))
                    continue
                chunk = key.fileobj.recv(65535)
            except BlockingIOError:
                continue
            except OSError:
                chooser.unregister(key.fileobj)
                ask["ended"] = True
                continue
            if chunk:
                ask["got"].append(chunk)
            else:
                chooser.unregister(key.fileobj)
                ask["ended"] = True
    return 0 if passes(asks, guest) else 1


if __name__ == "__main__":
    sys.exit(main())
PY
