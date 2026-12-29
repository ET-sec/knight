"""The net relay: an off-lab knight-net call's one road out, to the one address and port the gate approved.

knight-net's run profile denies the VM's whole limactl
tree every outbound IP connection, and macOS's sandbox cannot name an address in a network rule, only `*` or
`localhost`. So the address limit lives here, outside the VM and its sandbox: for one call, Knight starts one relay as
the user. It listens on one fixed loopback port, RELAY_PORT, which the run profile opens and nothing else. It dials
only the call's approved IPv4 address and port, for every connection, whatever the client sends. Inside the guest a
per-call rule (the turn) sends the approved address and port to Lima's host alias and this port. If guest root removes
the turn, its connections meet the sandbox's IP deny. If it dials this port itself, it reaches only the approved
address.

The relay reads nothing it carries, never looks up a name, and only copies bytes both ways, counting them. It binds
127.0.0.1 alone; it sets SO_REUSEADDR so it can bind over its last call's TIME_WAIT, and nothing that lets
another live listener share its port. A port that is taken is a refusal,
never a move to another port. It ends on a `close` line, on SIGTERM or SIGINT, and when its standard input reaches its
end. Its input is a pipe from the run loop that started it, so a run loop that dies, even by SIGKILL, ends the relay
too. On macOS it runs under its own sandbox profile, sandbox/vm/sandbox-netrelay.sb: deny by default, outbound TCP to the
approved port only, its one listener, no file writes and no new process.

Residual (plan D, R1): while a call is open, any process on this machine that connects to 127.0.0.1:RELAY_PORT reaches
the approved address and port. A loopback TCP peer cannot be tied to a process on macOS. The reach is held to that
one address and port, for the call's length, and to at most MAX_OPEN connections at once.

    python -m knight.netrelay <address> <port> [--listen-port <n>]

prints one JSON line `{"event": "ready", ...}` once it listens, or `{"event": "refused", "reason": ...}` and exits 2
(approval) or 3 (the port is taken), and one `{"event": "closed", ...}` line with its counts when it ends. The run loop
names no --listen-port: it is for the tests, which may not hold the fixed port.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import ipaddress
import json
import os
import signal
import socket
import struct
import sys
import threading
import time
from collections.abc import Callable
from types import FrameType

from knight import guard, layout

# The one loopback port the relay listens on and knight-net's run profile opens (plan D, decision 3): next to Lima's
# pinned SSH forwarder port, 60022. sandbox/vm/sandbox-netrelay.sb names the same number, and tests/test_netrelay.py reads
# both.
RELAY_PORT = 60023
LISTEN = "127.0.0.1"
# Lima's user-mode network as the guest sees it: the host alias 192.168.5.2, where the turn sends the approved address,
# and the rest of its gateway's subnet. A target there would send the call back to this relay or into Lima itself.
LIMA_NETWORK = ipaddress.ip_network("192.168.5.0/24")
MAX_OPEN = 64  # connections carried at once; one more is closed at once and counted refused
CONNECT_SECONDS = 10.0
BUFFER = 65536
POLL_SECONDS = 0.2  # how often the accept loop looks for a close
# How long the relay keeps its last judgment of the approved address against this machine's own addresses and
# gateways before it asks again at a dial.
RECHECK_SECONDS = 2.0
# A dial that fails with one of these failed for a cause on this machine (no route, no network, no source address),
# never the target's answer; a refusal (ECONNREFUSED) or a timeout is the target's.
LOCAL_DIAL_ERRNOS = frozenset({errno.ENETUNREACH, errno.ENETDOWN, errno.EADDRNOTAVAIL})
EXIT_REFUSED = 2
EXIT_TAKEN = 3
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
PROFILE = ("vm", "sandbox-netrelay.sb")  # the folder's short name (layout.folder) and the file, under gate.repo_root


class RelayError(Exception):
    """The relay was refused: an address or port it may not dial, or a port it cannot hold alone."""


def listen_refusal(host: object) -> str | None:
    """None when `host` is 127.0.0.1 itself; the words that refuse it otherwise.

    The relay's own sandbox profile allows a bind on RELAY_PORT at every address the Mac owns, 0.0.0.0 among them,
    since `localhost` in a sandbox rule matches them all (the Mac's check 5). So this check, in the
    relay's own code, is what holds its listener to loopback: open() asks it of LISTEN before the bind and of the
    address the kernel reports after it, and doctor's reader (confine.relay_listener_problems) asks the same of every
    socket on the port. No other loopback address, no name and no wildcard passes.
    """
    if host == "127.0.0.1":
        return None
    return f"the relay listens on 127.0.0.1 alone, and {host!r} is not it: its profile would let it listen on every address the Mac owns"


def approved(address: object, port: object) -> tuple[str, int]:
    """The address in its one spelling and the port, when the relay may dial them; a RelayError naming why otherwise.

    The address is exactly one literal by the guard's own rule (guard.one_literal: no name, prefix, list, range, zone
    or mapped form). It must be IPv4, because the turn sends it to Lima's host alias, which is IPv4. It must not be in
    Lima's user-mode network, and run.literal_refusal must pass it with no daemon to ask: no loopback and nothing on
    the never-connect list. Last, read here in the relay itself (read 9f7f7c3b, medium 1), it must not be one of this
    machine's own addresses (own_addresses) or a default gateway where one can be read (default_gateways): the relay
    dials from the Mac, outside the virtual machine, so either would carry guest traffic to the Mac's own services or
    its router. An own address that cannot be read refuses, and so does a route table that cannot be read whole (a
    gateway the relay cannot know is one it cannot refuse). The run loop asks the daemon's own networks and the prefixes
    this machine is on before it starts the relay. The port is one whole number from 1 to 65535, never text, a bool or
    a float.
    """
    if type(port) is not int or not 1 <= port <= 65535:
        raise RelayError(f"the relay dials one TCP port, a whole number from 1 to 65535, and {port!r} is not one")
    try:
        canonical = guard.one_literal(address)
    except guard.GuardError as exc:
        raise RelayError(f"the relay dials one address literal, as the guard opens one: {exc}") from None
    ip = ipaddress.ip_address(canonical)
    if ip.version != 4:
        raise RelayError(f"the relay dials IPv4 only, since the turn sends the approved address to Lima's IPv4 host alias, and {canonical!r} is IPv6")
    if ip in LIMA_NETWORK:
        raise RelayError(f"{canonical!r} is in Lima's user-mode network ({LIMA_NETWORK}), where the turn sends the relay's own port, so no target can be there")
    # Imported here: run is the harness, and only this check of it is the relay's.
    from knight import run

    refused = run.literal_refusal(canonical, canonical)
    if refused:
        raise RelayError(refused)
    not_this_machine(canonical)
    return canonical, port


def not_this_machine(canonical: str) -> None:
    """A RelayError when `canonical` is one of this machine's own addresses or a default gateway, read now. approved()
    asks it at the start, and the relay asks it again before its dials (Relay's
    `recheck`): the Mac may join another network while a call runs."""
    ip = ipaddress.ip_address(canonical)
    if ip in own_addresses():
        raise RelayError(f"{canonical!r} is this machine's own address; the relay dials from the Mac, so it would reach this machine's own services, and Knight does not connect to it")
    if ip in default_gateways():
        raise RelayError(f"{canonical!r} is this machine's default gateway, its router, which no target off the lab can be")


class _IfAddrs(ctypes.Structure):
    """The head of libc's struct ifaddrs: the fields every platform puts first, read only through libc's own list."""


_IfAddrs._fields_ = [
    ("ifa_next", ctypes.POINTER(_IfAddrs)),
    ("ifa_name", ctypes.c_char_p),
    ("ifa_flags", ctypes.c_uint),
    ("ifa_addr", ctypes.c_void_p),
]


def own_addresses() -> frozenset[ipaddress.IPv4Address]:
    """Every IPv4 address on this machine's interfaces, loopback included, read with getifaddrs in this process.

    In this process and with no command, since the relay's profile starts no process (authorize.host_networks runs
    ifconfig or ip). getifaddrs reads the kernel's interface list (sysctl on macOS, netlink on Linux) and allocates
    the list itself; this reads each entry's address family (on macOS one byte after a length byte, on Linux a native
    short) and, for IPv4, the four address bytes that follow the port. A failed read is a
    RelayError, so approved() refuses rather than passing an address it could not judge.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    getifaddrs = libc.getifaddrs
    getifaddrs.argtypes = [ctypes.POINTER(ctypes.POINTER(_IfAddrs))]
    getifaddrs.restype = ctypes.c_int
    freeifaddrs = libc.freeifaddrs
    freeifaddrs.argtypes = [ctypes.POINTER(_IfAddrs)]
    freeifaddrs.restype = None
    head = ctypes.POINTER(_IfAddrs)()
    if getifaddrs(ctypes.byref(head)) != 0:
        raise RelayError(f"cannot read this machine's own addresses: getifaddrs: {os.strerror(ctypes.get_errno())}")
    found: set[ipaddress.IPv4Address] = set()
    try:
        node = head
        while node:
            sockaddr = node.contents.ifa_addr
            if sockaddr:
                raw = ctypes.string_at(sockaddr, 8)
                family = raw[1] if sys.platform == "darwin" else int.from_bytes(raw[:2], sys.byteorder)
                if family == socket.AF_INET:
                    found.add(ipaddress.IPv4Address(raw[4:8]))
            node = node.contents.ifa_next
    finally:
        freeifaddrs(head)
    return frozenset(found)


ROUTE_TABLE = "/proc/net/route"
ROUTE_COLUMNS = ("Iface", "Destination", "Gateway", "Flags")
RTF_GATEWAY = 0x2


class RouteTableError(RelayError):
    """A route table that cannot be read whole: it gives no verdict, so the relay refuses."""


def proc_route_gateways(text: str) -> frozenset[ipaddress.IPv4Address]:
    """The gateways of the default routes in Linux's /proc/net/route text: destination 0.0.0.0 with the gateway flag.

    Each field is hexadecimal, an address in the kernel's byte order (little endian on every host Knight runs on). A
    table whose header is not the kernel's, or with a row of fewer than four fields or one that is not hexadecimal, is
    a RouteTableError: no verdict, never the gateways of the rows read before it.
    """
    lines = text.splitlines()
    if not lines or tuple(lines[0].split()[:4]) != ROUTE_COLUMNS:
        raise RouteTableError(f"{ROUTE_TABLE} does not begin with the kernel's header ({' '.join(ROUTE_COLUMNS)})")
    found: set[ipaddress.IPv4Address] = set()
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 4:
            raise RouteTableError(f"a row of {ROUTE_TABLE} has fewer than four fields: {line!r}")
        try:
            destination, gateway, flags = int(fields[1], 16), int(fields[2], 16), int(fields[3], 16)
        except ValueError:
            raise RouteTableError(f"a row of {ROUTE_TABLE} is not hexadecimal: {line!r}") from None
        if destination == 0 and flags & RTF_GATEWAY and gateway:
            found.add(ipaddress.IPv4Address(gateway.to_bytes(4, "little")))
    return frozenset(found)


# macOS's routing messages (net/route.h) as sysctl NET_RT_DUMP writes them: a header of ROUTE_HEADER bytes, then one
# socket address for each bit of the header's address mask, lowest bit first, each padded to four bytes. The
# destination is the mask's first bit and the gateway its second, so they are the first two addresses.
ROUTE_NAME = (4, 17, 0, socket.AF_INET, 1, 0)  # CTL_NET, PF_ROUTE, any protocol, IPv4 alone, NET_RT_DUMP, every flag
ROUTE_VERSION = 5
ROUTE_HEADER = 92
ROUTE_FIELDS = struct.Struct("=HBBH2xii")  # the message's length, version, type, interface index, flags, address mask
ROUTE_DESTINATION = 0x1
ROUTE_GATEWAY = 0x2
ROUTE_SLACK = 4096  # room for routes added between asking the table's size and reading it
ANY = ipaddress.IPv4Address("0.0.0.0")


def _route_pair(body: bytes, mask: int) -> tuple[ipaddress.IPv4Address | None, ipaddress.IPv4Address | None]:
    """The destination and the gateway of one routing message's socket addresses, each when it is IPv4 and whole.

    A socket address begins with its length and its family, one byte each; an IPv4 one carries its address after two
    port bytes. A length of zero (a default route's netmask) takes four bytes. An address the message's own length
    cuts short, and an IPv4 one too short to hold its address, is a RouteTableError.
    """
    found: dict[int, ipaddress.IPv4Address] = {}
    at = 0
    for bit in (ROUTE_DESTINATION, ROUTE_GATEWAY):
        if not mask & bit:
            continue
        if at + 2 > len(body):
            raise RouteTableError("a routing message ends early: its address mask names more socket addresses than it holds")
        size, family = body[at], body[at + 1]
        if at + size > len(body):
            raise RouteTableError("a routing message ends early: a socket address runs past the message's own length")
        if family == socket.AF_INET and size:
            if size < 8:
                raise RouteTableError(f"a routing message's IPv4 socket address is too short to hold its address ({size} bytes)")
            found[bit] = ipaddress.IPv4Address(body[at + 4:at + 8])
        at += (size + 3) & ~3 if size else 4
    return found.get(ROUTE_DESTINATION), found.get(ROUTE_GATEWAY)


def route_dump_gateways(dump: bytes) -> frozenset[ipaddress.IPv4Address]:
    """The gateways of the default routes in macOS's routing messages: destination 0.0.0.0 with the gateway flag.

    The same rule as proc_route_gateways holds on Linux. A default route through an interface (a tunnel) names a link
    level gateway and no gateway flag, so it names none here. The dump is read whole or gives no verdict:
    a message of another version, a message that claims less than its own header, a message or a tail of bytes
    the dump ends inside, and a malformed socket address are each a RouteTableError, never the gateways read before
    them. An empty dump is a table with no routes.
    """
    found: set[ipaddress.IPv4Address] = set()
    offset = 0
    while offset < len(dump):
        if offset + ROUTE_HEADER > len(dump):
            raise RouteTableError(f"the route dump ends early: {len(dump) - offset} bytes are left, fewer than a message's header")
        length, version, _kind, _index, flags, mask = ROUTE_FIELDS.unpack_from(dump, offset)
        if length < ROUTE_HEADER:
            raise RouteTableError(f"a routing message claims {length} bytes, fewer than its own header")
        if offset + length > len(dump):
            raise RouteTableError(f"the route dump ends early: a message claims {length} bytes and {len(dump) - offset} are left")
        if version != ROUTE_VERSION:
            raise RouteTableError(f"a routing message is of version {version}, and this reader lays out version {ROUTE_VERSION} alone")
        if flags & RTF_GATEWAY:
            destination, gateway = _route_pair(dump[offset + ROUTE_HEADER:offset + length], mask)
            if destination == ANY and gateway is not None and gateway != ANY:
                found.add(gateway)
        offset += length
    return frozenset(found)


def route_dump() -> bytes:
    """macOS's IPv4 route table as the kernel's routing messages, read with sysctl in this process; OSError otherwise.

    In this process and with no command, as own_addresses reads the interfaces: the relay's profile starts no process
    and allows sysctl reads. The table's size is asked first, then the table is read into that much and some slack;
    a table that grew past the slack between the two is asked again.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    sysctl = libc.sysctl
    sysctl.argtypes = [ctypes.POINTER(ctypes.c_int), ctypes.c_uint, ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t),
                       ctypes.c_void_p, ctypes.c_size_t]
    sysctl.restype = ctypes.c_int
    name = (ctypes.c_int * len(ROUTE_NAME))(*ROUTE_NAME)
    for _ in range(3):
        size = ctypes.c_size_t(0)
        if sysctl(name, len(ROUTE_NAME), None, ctypes.byref(size), None, 0) != 0:
            raise OSError(ctypes.get_errno(), "sysctl NET_RT_DUMP: the route table's size")
        table = ctypes.create_string_buffer(size.value + ROUTE_SLACK)
        size.value = len(table)
        if sysctl(name, len(ROUTE_NAME), table, ctypes.byref(size), None, 0) == 0:
            return table.raw[:size.value]
        if ctypes.get_errno() != errno.ENOMEM:
            raise OSError(ctypes.get_errno(), "sysctl NET_RT_DUMP: the route table")
    raise OSError(errno.ENOMEM, "sysctl NET_RT_DUMP: the route table kept growing")


def default_gateways(platform: str | None = None) -> frozenset[ipaddress.IPv4Address]:
    """This machine's IPv4 default gateways, read in this process with no command; a RelayError when they cannot be.

    On Linux from /proc/net/route. On macOS, where the relay runs, from the kernel's routing messages (route_dump,
    sysctl NET_RT_DUMP), so the relay refuses the Mac's router itself, beside the
    run loop, which refuses every address on a prefix this machine is on unless the scope names it
    (authorize.own_networks). A table that cannot be read, or cannot be read whole, gives no verdict, and approved()
    then refuses every call until it can. So does a system with no reader here. `platform` is
    sys.platform unless a test names another.
    """
    platform = platform or sys.platform
    try:
        if platform == "darwin":
            return route_dump_gateways(route_dump())
        if platform == "linux":
            with open(ROUTE_TABLE, encoding="ascii") as table:
                return proc_route_gateways(table.read())
    except (OSError, UnicodeDecodeError, RouteTableError) as exc:
        raise RelayError(f"cannot read this machine's default gateways, so the relay cannot refuse its router: {exc}") from None
    raise RelayError(f"cannot read this machine's default gateways on {platform}: the relay reads them on macOS and Linux alone")


def launcher_env() -> dict[str, str]:
    """The variable a macOS framework build's launcher would set, or an empty dict on any other build. The relay starts
    without that launcher (sandboxed_argv), and this variable is how Python then finds the virtual environment.

    `__PYVENV_LAUNCHER__` holds this interpreter's path with its folder resolved and its own name kept, so a link in a
    virtual environment stays a link (CPython 3.12.10, Mac/Tools/pythonw.c `main`). Python takes it as its executable,
    looks for pyvenv.cfg one folder above it, then beside it, and drops the variable from its environment
    (Modules/getpath.py and Modules/getpath.c)."""
    from knight.sandbox import framework_program

    if framework_program() is None:
        return {}
    folder, name = os.path.split(sys.executable)
    return {"__PYVENV_LAUNCHER__": os.path.join(os.path.realpath(folder), name)}


def sandboxed_argv(address: str, port: int, *, python: str | None = None, deadline: float | None = None) -> list[str]:
    """The command that starts one call's relay under its own profile, sandbox/vm/sandbox-netrelay.sb, on macOS.

    The profile's two parameters come first. `PYTHON` is the one program the profile lets sandbox-exec start, as a
    literal path, and sandbox-exec starts the interpreter by its resolved path, so `PYTHON` is the interpreter's real
    path, every link resolved here (the Mac's check 5: a venv's link named as `PYTHON` fails, exit
    71). A link is never passed through as `PYTHON`. The program the command runs is still the interpreter as given, a
    venv's link among them, so that venv's packages are the ones the relay imports. `python` is this interpreter unless
    named; it must be an absolute path that resolves to a file this user may run, or the command is refused.

    When no `python` is named and this Python is a macOS framework build, `PYTHON` and the program the command runs are
    both the one inside Python.app (sandbox.framework_program), since the profile denies the launcher's own start of it.
    The relay's environment then needs launcher_env.

    `PORT` stands in the profile's one outbound rule as `"*:" PORT`, so it is one whole TCP port, checked here as
    approved() checks it, never text that could widen the rule. The address is checked by the relay itself, in
    main(), before it binds anything.
    """
    if type(port) is not int or not 1 <= port <= 65535:
        raise RelayError(f"the relay dials one TCP port, a whole number from 1 to 65535, and {port!r} is not one")
    from knight.sandbox import framework_program

    given = (framework_program() or sys.executable) if python is None else python
    if not given or not os.path.isabs(given):
        raise RelayError(f"the relay's interpreter must be named by an absolute path, and {given!r} is not one")
    real = os.path.realpath(given)
    if not os.path.isfile(real) or not os.access(real, os.X_OK):
        raise RelayError(f"the relay's interpreter {given!r} resolves to {real!r}, which is not a program this user may run")
    from knight.gate import repo_root

    profile = layout.folder(PROFILE[0], repo_root()) / PROFILE[1]
    if not profile.is_file():
        raise RelayError(f"the relay's sandbox profile {profile} is not there, and the relay never runs without it")
    return [SANDBOX_EXEC, "-D", f"PYTHON={real}", "-D", f"PORT={port}", "-f", str(profile),
            given, "-B", "-m", "knight.netrelay", address, str(port), *(["--deadline", repr(float(deadline))] if deadline is not None else [])]


def no_delay(sock: socket.socket) -> None:
    """TCP_NODELAY on one of the relay's sockets, so the relay adds no Nagle hold of its own to what it carries.

    A race burst relies on HTTP/1.1 last-byte sync, and the relay is one more
    TCP leg between the guest and the target. The option changes timing only, never what is carried or to whom.
    """
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


def dial(address: str, port: int) -> socket.socket:
    """One TCP connection to `address`, an IPv4 literal, at `port`, with no name lookup and TCP_NODELAY; OSError when
    it fails."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        no_delay(sock)
        sock.settimeout(CONNECT_SECONDS)
        sock.connect((address, port))
        sock.settimeout(None)
    except BaseException:
        sock.close()
        raise
    return sock


# The accept() errors that concern one connection, or a brief lack of descriptors or buffers: waited out, never the
# end of the relay. Any other ends it, and its closed line says why (Relay.ended).
ACCEPT_GOES_ON = frozenset({errno.ECONNABORTED, errno.EINTR, errno.EAGAIN, errno.EPROTO, errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})
ACCEPT_WAIT_SECONDS = 0.05
# What the closed line says when a signal, never the run loop's close line, ended the relay.
SIGNALLED = "signalled"
# What it says when the call's hard deadline, read on the wall clock, ended it.
DEADLINE = "deadline"


class Relay:
    """One call's relay: a listener on LISTEN and one port, and a dial to one address and port for each connection.

    The caller approves `address` and `port` first (approved()); the relay itself never chooses a destination. `dial`
    is the one function that opens a connection to the target, which a test may wrap.
    """

    def __init__(self, address: str, port: int, *, listen_port: int = RELAY_PORT,
                 dial: Callable[[str, int], socket.socket] = dial, deadline: float | None = None,
                 recheck: Callable[[], object] | None = None) -> None:
        self.address = address
        # Asked again before a dial, its answer kept RECHECK_SECONDS: a RelayError it raises ends the relay.
        self._recheck = recheck
        self._checked: tuple[float, str | None] | None = None
        # The call's hard deadline, seconds since the epoch on the wall clock, which serve() reads on every poll, so a
        # sleep of the Mac that stops the run loop's monotonic timer does not keep the relay carrying.
        self.deadline = deadline
        self.to = port
        self._listen_port = listen_port
        self._dial = dial
        self._listener: socket.socket | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._live: set[socket.socket] = set()
        self._carrying = 0
        self._threads: list[threading.Thread] = []
        self._counts = {"connections": 0, "refused": 0, "failed": 0, "local": 0, "to_target": 0, "from_target": 0}
        # Why the relay ended before it was told to (its listener failed), or None.
        self.ended: str | None = None
        # Set by the signal handler alone (on_signal): a plain attribute, so the handler takes no lock.
        self._signalled = False

    @property
    def port(self) -> int:
        """The port the listener holds (RELAY_PORT unless a test asked for another)."""
        if self._listener is None:
            raise RelayError("the relay is not listening")
        return int(self._listener.getsockname()[1])

    def counts(self) -> dict[str, int]:
        """Connections carried, connections refused for MAX_OPEN, dials that failed (never in `connections`),
        of those the dials that failed for a cause on this machine (`local`:
        LOCAL_DIAL_ERRNOS), and bytes each way, so far."""
        with self._lock:
            return dict(self._counts)

    def open(self) -> None:
        """Listen on LISTEN at the port, alone: a port another socket holds is a RelayError, never another port.

        LISTEN must be 127.0.0.1 (listen_refusal), and so must the address the kernel reports once the socket is
        bound; either refusal comes before the socket listens.
        """
        refused = listen_refusal(LISTEN)
        if refused:
            raise RelayError(refused)
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            # SO_REUSEADDR alone: the relay closes its side of a call's connections first, so its port
            # holds a TIME_WAIT for about 30 s after a call, and the next call's relay must bind over it. It never lets
            # two live listeners share 127.0.0.1 at this port, and SO_REUSEPORT, which would, is never set. On macOS it
            # lets this bind sit beside a wildcard listener on the port; the run loop reads the port's holders once the
            # relay says it is ready, before any turn, and refuses anything but this relay (daemons.relay_port_refusal).
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((LISTEN, self._listen_port))
        except OSError as exc:
            sock.close()
            raise RelayError(f"{LISTEN}:{self._listen_port} is taken or cannot be held ({exc.strerror or exc}); the relay never moves to another port") from None
        try:
            refused = listen_refusal(sock.getsockname()[0])
            if not refused:
                sock.listen(MAX_OPEN)
                sock.settimeout(POLL_SECONDS)
        except OSError as exc:
            sock.close()
            raise RelayError(f"{LISTEN}:{self._listen_port} is taken or cannot be held ({exc.strerror or exc}); the relay never moves to another port") from None
        if refused:
            sock.close()
            raise RelayError(refused)
        self._listener = sock

    def serve(self) -> None:
        """Accept and carry connections until close(); returns once the listener is closed."""
        listener = self._listener
        if listener is None:
            raise RelayError("the relay is not listening")
        while not (self._stop.is_set() or self._signalled):
            if self.deadline is not None and time.time() >= self.deadline:
                self.ended = DEADLINE
                break
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if self._stop.is_set() or self._signalled:
                    break
                if exc.errno in ACCEPT_GOES_ON:
                    self._stop.wait(ACCEPT_WAIT_SECONDS)
                    continue
                self.ended = f"its listener failed ({errno.errorcode.get(exc.errno or 0, exc.errno)}: {exc.strerror or exc})"
                break
            with self._lock:
                full = (self._carrying >= MAX_OPEN or self._stop.is_set() or self._signalled
                        or (self.deadline is not None and time.time() >= self.deadline))  # past the deadline no new connection is carried
                if full:
                    self._counts["refused"] += 1
                else:
                    self._carrying += 1
                    self._counts["connections"] += 1
                    self._live.add(client)
            if full:
                client.close()
                continue
            t = threading.Thread(target=self._carry, args=(client,), daemon=True)
            self._threads.append(t)
            t.start()

    def _asked_again(self) -> str | None:
        """Why the approved address may no longer be dialled (`recheck`), its answer kept RECHECK_SECONDS; None when it
        may, or when the relay was given no recheck. A recheck that cannot be answered refuses."""
        if self._recheck is None:
            return None
        now = time.monotonic()
        with self._lock:
            if self._checked is not None and now - self._checked[0] < RECHECK_SECONDS:
                return self._checked[1]
        why: str | None = None
        try:
            self._recheck()
        except RelayError as exc:
            why = f"the approved address may no longer be dialled: {exc}"
        except Exception as exc:  # noqa: BLE001 - an address the relay cannot judge again is one it does not dial
            why = f"the approved address could not be judged again before a dial ({type(exc).__name__}: {exc})"
        with self._lock:
            self._checked = (now, why)
        return why

    def _carry(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(None)
            no_delay(client)
            refused = self._asked_again()
            if refused is not None:
                with self._lock:
                    self._counts["connections"] -= 1
                    self._counts["failed"] += 1
                    self.ended = self.ended or refused
                self._stop.set()
                return
            try:
                upstream = self._dial(self.address, self.to)
            except OSError as exc:
                with self._lock:
                    self._counts["connections"] -= 1
                    self._counts["failed"] += 1
                    # No route or no network here: the Mac's own cause, never the target's answer.
                    if exc.errno in LOCAL_DIAL_ERRNOS:
                        self._counts["local"] += 1
                return
            with self._lock:
                if self._stop.is_set():
                    return
                self._live.add(upstream)
            back = threading.Thread(target=self._pump, args=(upstream, client, "from_target"), daemon=True)
            back.start()
            self._pump(client, upstream, "to_target")
            back.join()
        finally:
            with self._lock:
                self._carrying -= 1
                for sock in (client, upstream):
                    if sock is not None:
                        self._live.discard(sock)
            for sock in (client, upstream):
                if sock is not None:
                    sock.close()

    def _pump(self, src: socket.socket, dst: socket.socket, key: str) -> None:
        """Copy src to dst until src ends, counting the bytes under `key`; then end dst's sending side."""
        try:
            while True:
                data = src.recv(BUFFER)
                if not data:
                    break
                dst.sendall(data)
                with self._lock:
                    self._counts[key] += len(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass

    def close(self) -> None:
        """Stop accepting, close the listener and every connection; safe to call twice. Never from a signal handler: it
        takes the lock serve() holds (on_signal)."""
        self._stop.set()
        with self._lock:
            live = list(self._live)
            self._live.clear()
        for sock in live:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
        if self._listener is not None:
            self._listener.close()


def _say(event: dict[str, object]) -> None:
    """One JSON line on standard output; a run loop that is gone (a closed pipe) is not an error here.

    Once a write fails, standard output is dropped (None), so nothing more is written and the interpreter's flush at
    exit skips it; nothing opens a file, which the relay's profile denies.
    """
    if sys.stdout is None:
        return
    try:
        print(json.dumps(event), flush=True)
    except OSError:
        sys.stdout = None


def _watch(box: Relay) -> None:
    """Close the relay on a `close` line or when standard input ends (the run loop closed its pipe or died)."""
    for line in sys.stdin:
        if line.strip() == "close":
            break
    box.close()


def on_signal(box: Relay) -> Callable[[int, FrameType | None], None]:
    """The relay's SIGTERM and SIGINT handler: it marks the relay signalled and does nothing else.

    A handler that closed the relay took the lock serve() holds, and one that set the stop Event took the Event's own
    lock, which serve() holds while it waits; a signal landing inside either hung the relay with its listener open. The
    mark is a plain attribute: serve() sees it within POLL_SECONDS and returns, main() closes the relay outside the
    signal, and the closed line says `ended: signalled`.
    """

    def stop(signum: int, frame: FrameType | None) -> None:
        box._signalled = True

    return stop


def closed_line(box: Relay) -> dict[str, object]:
    """The relay's last line: its counts, and why it ended before it was told to when it did:
    its listener failed, or a signal ended it (SIGNALLED)."""
    ended = box.ended or (SIGNALLED if box._signalled else None)
    return {"event": "closed", **box.counts(), **({"ended": ended} if ended else {})}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m knight.netrelay", description="one off-lab knight-net call's relay")
    parser.add_argument("address")
    parser.add_argument("port")
    parser.add_argument("--listen-port", type=int, default=RELAY_PORT)
    parser.add_argument("--deadline", type=float, default=None, help="the call's hard deadline, seconds since the epoch")
    args = parser.parse_args(argv)
    port: object = int(args.port) if args.port.isascii() and args.port.isdigit() else args.port
    try:
        address, to = approved(args.address, port)
    except RelayError as exc:
        _say({"event": "refused", "reason": str(exc)})
        return EXIT_REFUSED
    box = Relay(address, to, listen_port=args.listen_port, deadline=args.deadline, recheck=lambda: not_this_machine(address))
    try:
        box.open()
    except RelayError as exc:
        _say({"event": "refused", "reason": str(exc)})
        return EXIT_TAKEN

    signal.signal(signal.SIGTERM, on_signal(box))
    signal.signal(signal.SIGINT, on_signal(box))
    threading.Thread(target=_watch, args=(box,), daemon=True).start()
    _say({"event": "ready", "listen": f"{LISTEN}:{box.port}", "port": box.port, "to": f"{address}:{to}"})
    box.serve()
    box.close()
    _say(closed_line(box))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
