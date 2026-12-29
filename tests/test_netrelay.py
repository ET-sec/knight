"""The net relay: one approved IPv4 address and port per call, on one loopback port.

An off-lab knight-net call reaches its target only through this relay on the Mac, outside the VM and its sandbox. These
tests hold its approval (one IPv4 literal, never a name, a prefix, IPv6 or an address no target off the lab can be),
that it dials only the approved address whatever a client sends, that it never shares its port, that it closes when
told, on SIGTERM and when the run loop that started it dies, and the text of its own sandbox profile
(sandbox/vm/sandbox-netrelay.sb). No Docker, no VM and no resolver: every socket here is on this machine's
loopback, and the relay is given a loopback target only in-process, past the approval its command line makes.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import sysconfig
import threading
import time
import venv
from collections.abc import Iterator
from pathlib import Path

import pytest

import childenv
from knight import addresses, netrelay

ROOT = Path(__file__).resolve().parent.parent
PROFILE = ROOT / "sandbox/vm" / "sandbox-netrelay.sb"
# A global IPv4 address (TEST-NET-3) the approval passes. No test dials it: the command line relay is only started,
# closed or killed here, never sent a connection.
GLOBAL = "203.0.113.7"


@pytest.fixture
def home() -> Path:
    """The private Knight home conftest gives this test, for the children it spawns."""
    return Path(os.environ["KNIGHT_HOME"])


def _echo_server() -> tuple[socket.socket, int, list[bytes], threading.Thread]:
    """A loopback server standing in for the target: it answers each connection with what it read, upper-cased."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    seen: list[bytes] = []

    def serve() -> None:
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                seen.append(data)
                conn.sendall(data.upper())

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return srv, srv.getsockname()[1], seen, t


@pytest.fixture
def running() -> Iterator[tuple[netrelay.Relay, list[tuple[str, int]], list[bytes]]]:
    """A relay in this process toward a loopback echo server, on a port the kernel picks, with every dial recorded."""
    srv, port, seen, _ = _echo_server()
    dials: list[tuple[str, int]] = []

    def dial(address: str, to: int) -> socket.socket:
        dials.append((address, to))
        return netrelay.dial(address, to)

    box = netrelay.Relay("127.0.0.1", port, listen_port=0, dial=dial)
    box.open()
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    try:
        yield box, dials, seen
    finally:
        box.close()
        t.join(timeout=5)
        srv.close()


def _ask(port: int, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
        c.sendall(data)
        out = b""
        while not out.endswith(b"\n"):
            chunk = c.recv(4096)
            if not chunk:
                break
            out += chunk
        return out


def _free(port: int) -> bool:
    """Whether 127.0.0.1:port can be bound now, i.e. nothing holds it."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _start(home: Path, *argv: str) -> subprocess.Popen[str]:
    return subprocess.Popen([sys.executable, "-B", "-m", "knight.netrelay", *argv], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=childenv.child_env(home), cwd=ROOT)


def _ready(proc: subprocess.Popen[str]) -> dict[str, object]:
    assert proc.stdout is not None
    line = proc.stdout.readline()
    event = json.loads(line)
    assert event["event"] == "ready", event
    return event


def test_the_relay_listens_on_one_fixed_loopback_port_beside_limas_ssh_forwarder() -> None:
    # Decision 3 of plan D: a fixed port next to the pinned 60022, named once here and read back by the profile test.
    assert netrelay.RELAY_PORT == 60023
    assert netrelay.LISTEN == "127.0.0.1"


@pytest.mark.parametrize("host", ["0.0.0.0", "", "127.0.0.2", "::1", "localhost", "192.0.2.1"])
def test_the_listen_address_is_127_0_0_1_and_nothing_else(host: str) -> None:
    # The relay's profile allows a bind on 0.0.0.0:60023 too, since `localhost`
    # in a sandbox rule matches every address the Mac owns. So the relay's own code alone holds it to loopback.
    assert netrelay.listen_refusal("127.0.0.1") is None
    words = netrelay.listen_refusal(host)
    assert words is not None and "127.0.0.1 alone" in words and repr(host) in words


@pytest.mark.parametrize("host", ["0.0.0.0", "", "127.0.0.2"])
def test_a_relay_told_to_listen_anywhere_but_127_0_0_1_refuses_before_it_binds(monkeypatch: pytest.MonkeyPatch, host: str) -> None:
    monkeypatch.setattr(netrelay, "LISTEN", host)
    box = netrelay.Relay(GLOBAL, 443, listen_port=0)
    with pytest.raises(netrelay.RelayError, match="127.0.0.1 alone"):
        box.open()
    with pytest.raises(netrelay.RelayError, match="not listening"):
        _ = box.port


def test_a_relay_whose_bound_socket_reports_another_address_closes_it_and_refuses(monkeypatch: pytest.MonkeyPatch) -> None:
    # The address the kernel reports for the bound socket is read back too, so a bind that landed anywhere but
    # 127.0.0.1 is closed before it listens.
    closed: list[bool] = []
    real_close = socket.socket.close

    def close(self: socket.socket) -> None:
        closed.append(True)
        real_close(self)

    box = netrelay.Relay(GLOBAL, 443, listen_port=0)
    with monkeypatch.context() as patched:
        patched.setattr(socket.socket, "getsockname", lambda self: ("0.0.0.0", 60023))
        patched.setattr(socket.socket, "close", close)
        with pytest.raises(netrelay.RelayError, match="127.0.0.1 alone"):
            box.open()
    assert closed
    with pytest.raises(netrelay.RelayError, match="not listening"):
        _ = box.port


@pytest.mark.parametrize(("address", "words"), [
    ("example.com", "one address literal"),
    ("203.0.113.0/24", "prefix"),
    ("203.0.113.7,203.0.113.8", "comma list"),
    ("203.0.113.7 203.0.113.8", "list"),
    ("2001:db8::7", "IPv4"),
    ("::ffff:203.0.113.7", "an IPv4 address inside an IPv6 one"),
    ("127.0.0.1", "names this machine"),
    ("169.254.169.254", "link-local"),
    ("192.168.65.2", "Docker Desktop"),
    ("192.168.5.2", "Lima's user-mode network"),
    ("192.168.5.15", "Lima's user-mode network"),
    ("", "empty"),
])
def test_the_approval_refuses_anything_but_one_ipv4_literal_a_target_off_the_lab_may_be(address: str, words: str) -> None:
    with pytest.raises(netrelay.RelayError, match=re.escape(words)):
        netrelay.approved(address, 443)


@pytest.mark.parametrize("port", [0, 65536, -1, True, "443", 443.0, None])
def test_the_approval_refuses_a_port_that_is_not_one_whole_tcp_port(port: object) -> None:
    with pytest.raises(netrelay.RelayError, match="one TCP port"):
        netrelay.approved(GLOBAL, port)


def test_the_approval_refuses_each_of_this_machines_own_addresses(monkeypatch: pytest.MonkeyPatch) -> None:
    # The relay runs on the Mac outside the virtual machine, so an approved address that is
    # one of this machine's own would carry guest traffic to the Mac's own services. Refused in the relay itself.
    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset({ipaddress.IPv4Address("198.51.100.20")}))
    monkeypatch.setattr(netrelay, "default_gateways", lambda: frozenset())
    with pytest.raises(netrelay.RelayError, match="this machine's own address"):
        netrelay.approved("198.51.100.20", 22)
    assert netrelay.approved(GLOBAL, 443) == (GLOBAL, 443)


def test_the_approval_refuses_a_default_gateway_where_it_can_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset())
    monkeypatch.setattr(netrelay, "default_gateways", lambda: frozenset({ipaddress.IPv4Address("198.51.100.1")}))
    with pytest.raises(netrelay.RelayError, match="default gateway"):
        netrelay.approved("198.51.100.1", 80)


def test_the_approval_refuses_when_this_machines_own_addresses_cannot_be_read(monkeypatch: pytest.MonkeyPatch) -> None:
    def unread() -> frozenset[ipaddress.IPv4Address]:
        raise netrelay.RelayError("cannot read this machine's own addresses: no")

    monkeypatch.setattr(netrelay, "own_addresses", unread)
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's own addresses"):
        netrelay.approved(GLOBAL, 443)


@pytest.mark.skipif(sys.platform != "linux", reason="reads the host with ip, as authorize.host_networks does on Linux")
def test_the_relays_own_read_finds_every_global_ipv4_address_the_host_reports() -> None:
    # The relay reads the interfaces with getifaddrs in its own process, since its profile starts no process; the
    # harness reads them with ip. Every IPv4 address the harness calls this machine's own, the relay finds too.
    from knight import authorize

    harness = {n.network.network_address for n in authorize.host_networks() if n.kind == "address" and n.network.version == 4}
    found = netrelay.own_addresses()
    assert harness and harness <= found
    assert ipaddress.IPv4Address("127.0.0.1") in found


def test_the_default_gateway_is_read_from_the_kernels_route_table_on_linux() -> None:
    table = (
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
        "eth0\t0000000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        "wg0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n"
        "eth1\t00000000\t0101A8C0\t0001\t0\t0\t200\t00000000\t0\t0\t0\n"
    )
    # A default route with the gateway flag names its gateway; one with no gateway flag (a link route) names none.
    assert netrelay.proc_route_gateways(table) == frozenset({ipaddress.IPv4Address("10.0.0.1")})


def _inet(address: str) -> bytes:
    """One IPv4 socket address as macOS lays it out: its length, the family, a port, the address, eight zero bytes."""
    return bytes([16, socket.AF_INET, 0, 0]) + ipaddress.IPv4Address(address).packed + bytes(8)


# A link level socket address (family 18, AF_LINK on macOS), as a route through an interface names its gateway.
_LINK = bytes([20, 18, 20, 0]) + bytes(16)


def _route_message(flags: int, sockaddrs: dict[int, bytes], *, version: int = 5) -> bytes:
    """One routing message as macOS's sysctl NET_RT_DUMP writes it.

    The 92 byte header (length, version, type, index, flags, the address mask), then one socket address for each bit
    of the mask, lowest bit first, each padded to four bytes; an empty one (a default route's netmask) is four zeros.
    """
    body = b""
    mask = 0
    for bit in sorted(sockaddrs):
        mask |= 1 << bit
        raw = sockaddrs[bit]
        body += raw + bytes(-len(raw) % 4) if raw else bytes(4)
    head = struct.pack("=HBBH2xii", 92 + len(body), version, 4, 0, flags, mask)
    return head + bytes(92 - len(head)) + body


def test_the_default_gateway_is_read_from_the_kernels_routing_messages_on_macos() -> None:
    # The open Low: on the Mac, where the relay runs, the default gateway was not read, so the relay
    # did not refuse it there. The route table is read as the kernel's own routing messages, parsed here.
    up_gateway_static, up_cloning = 0x803, 0x901
    dump = b"".join([
        # A default route with the gateway flag names its gateway.
        _route_message(up_gateway_static, {0: _inet("0.0.0.0"), 1: _inet("172.20.20.1"), 2: b"", 5: _inet("172.20.20.20")}),
        # A default route through an interface (a tunnel) has a link level gateway and no gateway flag: none.
        _route_message(up_cloning, {0: _inet("0.0.0.0"), 1: _LINK, 2: b"", 5: _inet("100.64.0.9")}),
        # A route to one network through a router is not a default route.
        _route_message(up_gateway_static, {0: _inet("10.0.0.0"), 1: _inet("10.0.0.9"), 2: _inet("255.0.0.0")}),
        # A second interface's default route names its gateway too.
        _route_message(up_gateway_static, {0: _inet("0.0.0.0"), 1: _inet("192.168.1.1"), 2: b""}),
    ])
    both = frozenset({ipaddress.IPv4Address("172.20.20.1"), ipaddress.IPv4Address("192.168.1.1")})
    assert netrelay.route_dump_gateways(dump) == both
    assert netrelay.route_dump_gateways(b"") == frozenset()


def _darwin_dump() -> bytes:
    return _route_message(0x803, {0: _inet("0.0.0.0"), 1: _inet("172.20.20.1"), 2: b"", 5: _inet("172.20.20.20")})


@pytest.mark.parametrize(("tail", "words"), [
    # A message cut short at the end of the dump: the gateway it would have named is unknown.
    (_route_message(0x803, {0: _inet("0.0.0.0"), 1: _inet("203.0.113.1"), 2: b""})[:-6], "ends early"),
    # Bytes after the last message too few for a header.
    (bytes(40), "ends early"),
    # A message that claims no length, or less than its own header.
    (bytes(92), "claims"),
    # A message of another version, which this reader cannot lay out.
    (_route_message(0x803, {0: _inet("0.0.0.0"), 1: _inet("198.51.100.1"), 2: b""}, version=4), "version"),
    # A message whose address mask names more socket addresses than its length holds.
    (struct.pack("=HBBH2xii", 96, 5, 4, 0, 0x803, 0x7) + bytes(76) + bytes([16, socket.AF_INET, 0, 0]), "ends early"),
    # An IPv4 socket address too short to hold its address.
    (struct.pack("=HBBH2xii", 100, 5, 4, 0, 0x803, 0x3) + bytes(76) + bytes([4, socket.AF_INET, 0, 0]) + _inet("0.0.0.0")[:4], "too short"),
], ids=["cut_message", "short_tail", "no_length", "other_version", "mask_overrun", "short_ipv4"])
def test_a_route_dump_that_ends_early_or_is_malformed_gives_no_verdict(tail: bytes, words: str) -> None:
    # A gateway the relay cannot know is one it cannot refuse, so a dump it cannot read whole gives
    # no answer at all, never the gateways read before the fault.
    with pytest.raises(netrelay.RouteTableError, match=words):
        netrelay.route_dump_gateways(_darwin_dump() + tail)
    assert issubclass(netrelay.RouteTableError, netrelay.RelayError)


def test_bytes_that_are_no_route_table_give_no_verdict() -> None:
    with pytest.raises(netrelay.RouteTableError):
        netrelay.route_dump_gateways(bytes(range(256)) * 3)


def test_on_darwin_an_unreadable_route_table_refuses_every_call(monkeypatch: pytest.MonkeyPatch) -> None:
    def unread() -> bytes:
        raise OSError(1, "sysctl NET_RT_DUMP: the route table's size")

    monkeypatch.setattr(netrelay, "route_dump", unread)
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's default gateways"):
        netrelay.default_gateways("darwin")
    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset())
    read = netrelay.default_gateways
    monkeypatch.setattr(netrelay, "default_gateways", lambda: read("darwin"))
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's default gateways"):
        netrelay.approved(GLOBAL, 443)


def test_on_darwin_a_truncated_route_dump_refuses_every_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netrelay, "route_dump", lambda: _darwin_dump() + _darwin_dump()[:-6])
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's default gateways"):
        netrelay.default_gateways("darwin")
    monkeypatch.setattr(netrelay, "route_dump", _darwin_dump)
    assert netrelay.default_gateways("darwin") == frozenset({ipaddress.IPv4Address("172.20.20.1")})


def test_on_linux_an_unreadable_route_table_refuses_every_call(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(netrelay, "ROUTE_TABLE", str(tmp_path / "gone"))
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's default gateways"):
        netrelay.default_gateways("linux")


@pytest.mark.parametrize("table", [
    "",
    "eth0\t00000000\t0100000A\t0003\t0\t0\t100\t00000000\t0\t0\t0\n",
    "Iface\tDestination\tGateway \tFlags\nfoo\n",
    "Iface\tDestination\tGateway \tFlags\neth0\t00000000\tnothex\t0003\n",
], ids=["empty", "no_header", "short_row", "not_hex"])
def test_on_linux_a_route_table_that_is_malformed_gives_no_verdict(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, table: str) -> None:
    with pytest.raises(netrelay.RouteTableError):
        netrelay.proc_route_gateways(table)
    route = tmp_path / "route"
    route.write_text(table, encoding="ascii")
    monkeypatch.setattr(netrelay, "ROUTE_TABLE", str(route))
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's default gateways"):
        netrelay.default_gateways("linux")


def test_a_host_with_no_route_table_reader_refuses_every_call() -> None:
    with pytest.raises(netrelay.RelayError, match="cannot read this machine's default gateways"):
        netrelay.default_gateways("freebsd")


def _told_gateways() -> frozenset[ipaddress.IPv4Address]:
    """The IPv4 default gateways macOS's own netstat prints: the rows named default whose flags carry G."""
    out = subprocess.run(["/usr/sbin/netstat", "-rn", "-f", "inet"], capture_output=True, text=True, check=True, timeout=30).stdout
    told: set[ipaddress.IPv4Address] = set()
    for line in out.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[0] == "default" and "G" in fields[2]:
            try:
                told.add(ipaddress.IPv4Address(fields[1]))
            except ValueError:
                continue
    return frozenset(told)


@pytest.mark.skipif(sys.platform != "darwin", reason="reads macOS's route table, on the machine the relay runs on")
def test_the_relays_own_read_finds_every_default_gateway_macos_reports() -> None:
    told = _told_gateways()
    if not told:
        pytest.skip("this Mac has no IPv4 default gateway")
    assert told <= netrelay.default_gateways()


@pytest.mark.skipif(sys.platform != "darwin", reason="runs macOS's sandbox-exec with the relay's own profile")
def test_the_default_gateway_is_read_under_the_relays_own_profile_which_starts_no_process(home: Path) -> None:
    # The relay's profile denies every fork and every process start but its own Python, so the route table is read in
    # the relay's process (sysctl), never by a command. The profile names the Python by its real path.
    told = _told_gateways()
    if not told:
        pytest.skip("this Mac has no IPv4 default gateway")
    code = "from knight import netrelay; print(*sorted(str(a) for a in netrelay.default_gateways()))"
    argv = netrelay.sandboxed_argv(GLOBAL, 443)
    proc = subprocess.run(
        [*argv[:argv.index("-m")], "-c", code],
        capture_output=True, text=True, timeout=60, env=childenv.child_env(home, **netrelay.launcher_env()), cwd=ROOT, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert told <= {ipaddress.IPv4Address(a) for a in proc.stdout.split()}


def _interpreter_behind_links(tmp_path: Path) -> tuple[Path, Path]:
    """A stand-in interpreter, a program file, reached through two links as a venv's bin/python reaches its base."""
    real = tmp_path / "base" / "bin" / "python3.12"
    real.parent.mkdir(parents=True)
    real.write_text("#!/bin/sh\n", encoding="ascii")
    real.chmod(0o755)
    middle = tmp_path / "base" / "bin" / "python3"
    middle.symlink_to(real)
    link = tmp_path / "venv" / "bin" / "python"
    link.parent.mkdir(parents=True)
    link.symlink_to(middle)
    return link, real


def test_the_relays_sandboxed_command_names_the_interpreters_real_path_and_runs_the_link(tmp_path: Path) -> None:
    # The profile allows the exec of `PYTHON` as a literal, and sandbox-exec
    # execs the interpreter's resolved path, so `PYTHON` named by a venv's link fails (exit 71). The command resolves
    # it itself; the link is never passed as `PYTHON`, and stays the program the command runs, so the venv holds.
    link, real = _interpreter_behind_links(tmp_path)
    argv = netrelay.sandboxed_argv(GLOBAL, 443, python=str(link))
    assert argv == [netrelay.SANDBOX_EXEC, "-D", f"PYTHON={os.path.realpath(real)}", "-D", "PORT=443", "-f", str(PROFILE),
                    str(link), "-B", "-m", "knight.netrelay", GLOBAL, "443"]
    defines = [argv[i + 1] for i, word in enumerate(argv) if word == "-D"]
    middle = tmp_path / "base" / "bin" / "python3"
    assert defines == [f"PYTHON={os.path.realpath(real)}", "PORT=443"]
    assert not [d for d in defines if d.endswith((f"={link}", f"={middle}"))]
    assert netrelay.SANDBOX_EXEC == "/usr/bin/sandbox-exec"
    # With no interpreter named, it is this one, resolved the same way, on any build but a macOS framework one (the next test).
    own = netrelay.sandboxed_argv(GLOBAL, 443)
    if not sysconfig.get_config_var("PYTHONFRAMEWORK"):
        assert own[2] == f"PYTHON={os.path.realpath(sys.executable)}" and own[7] == sys.executable and netrelay.launcher_env() == {}


@pytest.mark.parametrize("copied", [False, True], ids=["linked", "copied"])
def test_on_a_framework_build_the_command_starts_the_program_its_launcher_would(tmp_path: Path, monkeypatch, copied: bool) -> None:
    # bin/python3.x is a launcher that replaces itself with the program in Python.app, and the profile lets one program
    # start. A virtual environment holds a link to that launcher or, made with --copies, a copy of it. The program has the
    # framework's own name, which is "PythonT" in a free-threaded build.
    base = tmp_path / "Python.framework" / "Versions" / "3.12"
    program, launcher = base / "Resources" / "Python.app" / "Contents" / "MacOS" / "PythonT", base / "bin" / "python3.12"
    for one in (program, launcher):
        one.parent.mkdir(parents=True)
        one.write_text("#!/bin/sh\n", encoding="ascii")
        one.chmod(0o755)
    own = tmp_path / "venv" / "bin" / "python"
    own.parent.mkdir(parents=True)
    if copied:
        own.write_bytes(launcher.read_bytes())
        own.chmod(0o755)
    else:
        own.symlink_to(launcher)
    # The environment's folder is itself reached through a link: that one is resolved, the interpreter's own is not.
    (tmp_path / "current").symlink_to(tmp_path / "venv")
    real_config = sysconfig.get_config_var
    monkeypatch.setattr(sysconfig, "get_config_var", lambda name: "PythonT" if name == "PYTHONFRAMEWORK" else real_config(name))
    monkeypatch.setattr(sys, "base_prefix", str(base))
    monkeypatch.setattr(sys, "executable", str(tmp_path / "current" / "bin" / "python"))
    real = os.path.realpath(program)
    assert netrelay.sandboxed_argv(GLOBAL, 443) == [netrelay.SANDBOX_EXEC, "-D", f"PYTHON={real}", "-D", "PORT=443", "-f", str(PROFILE),
                                                    real, "-B", "-m", "knight.netrelay", GLOBAL, "443"]
    assert netrelay.launcher_env() == {"__PYVENV_LAUNCHER__": os.path.join(os.path.realpath(own.parent), "python")}
    # A build with no program at that path is refused before anything starts, and the error names the path.
    program.unlink()
    with pytest.raises(netrelay.RelayError, match="Python.app"):
        netrelay.sandboxed_argv(GLOBAL, 443)


@pytest.mark.skipif(sys.platform != "darwin", reason="runs a macOS framework build's own program under the relay's profile")
@pytest.mark.parametrize("copied", [False, True], ids=["linked", "copied"])
def test_on_a_framework_build_the_relay_finds_the_packages_of_its_virtual_environment(tmp_path: Path, monkeypatch, copied: bool) -> None:
    # The relay imports Knight from its virtual environment and is given no import path, so sys.prefix must be that one.
    if not sysconfig.get_config_var("PYTHONFRAMEWORK"):
        pytest.skip("this Python is no framework build")
    folder = Path(os.path.realpath(tmp_path)) / "venv"
    venv.create(folder, symlinks=not copied, with_pip=False)
    monkeypatch.setattr(sys, "executable", str(folder / "bin" / "python"))
    argv = netrelay.sandboxed_argv(GLOBAL, 443)
    proc = subprocess.run([*argv[:argv.index("-m")], "-c", "import sys; print(sys.prefix)"], capture_output=True, text=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", ""), **netrelay.launcher_env()}, cwd="/", check=False)
    assert (proc.returncode, proc.stdout.strip()) == (0, str(folder)), proc.stderr


@pytest.mark.parametrize("which", ["dangling", "relative", "folder", "not_a_program", "empty"])
def test_the_relays_sandboxed_command_refuses_an_interpreter_it_cannot_resolve_to_a_program(tmp_path: Path, which: str) -> None:
    link, real = _interpreter_behind_links(tmp_path)
    if which == "dangling":
        real.unlink()
        python = str(link)
    elif which == "relative":
        python = "venv/bin/python"
    elif which == "folder":
        python = str(tmp_path)
    elif which == "not_a_program":
        real.chmod(0o644)
        python = str(link)
    else:
        python = ""
    with pytest.raises(netrelay.RelayError, match="interpreter"):
        netrelay.sandboxed_argv(GLOBAL, 443, python=python)


@pytest.mark.parametrize("port", ["*", "443", "443) (allow default", 0, 65536, True, 443.0])
def test_the_relays_sandboxed_command_puts_one_whole_port_in_the_profile_and_nothing_else(port: object) -> None:
    # `PORT` stands in the profile's one outbound rule, `"*:" PORT`, so anything but one whole port would widen it.
    with pytest.raises(netrelay.RelayError, match="one TCP port"):
        netrelay.sandboxed_argv(GLOBAL, port)  # type: ignore[arg-type]


@pytest.mark.skipif(sys.platform != "darwin", reason="runs macOS's sandbox-exec with the relay's own profile")
def test_the_relays_sandboxed_command_starts_the_relay_under_its_profile(home: Path) -> None:
    # The command as built, run for real with the environment it needs: the relay starts under its profile
    # and refuses an address it may not dial before it binds anything.
    proc = subprocess.run(netrelay.sandboxed_argv("127.0.0.1", 443), capture_output=True, text=True, timeout=60,
                          env=childenv.child_env(home, **netrelay.launcher_env()), cwd=ROOT, check=False)
    assert proc.returncode == netrelay.EXIT_REFUSED, proc.stderr
    assert json.loads(proc.stdout.splitlines()[0])["event"] == "refused"


def test_the_approval_of_the_command_line_refuses_this_machines_own_address(home: Path) -> None:
    own = next((str(a) for a in netrelay.own_addresses() if not a.is_loopback and not a.is_link_local
                and addresses.never_kind(a) is None and a not in netrelay.LIMA_NETWORK), None)
    if own is None:
        pytest.skip("this host has no IPv4 address of its own outside loopback")
    proc = _start(home, own, "22", "--listen-port", "0")
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == netrelay.EXIT_REFUSED
    assert "this machine's own address" in json.loads(out.splitlines()[0])["reason"]


def test_the_approval_gives_the_one_spelling_of_a_global_ipv4_address_and_its_port() -> None:
    assert netrelay.approved(GLOBAL, 443) == (GLOBAL, 443)
    assert netrelay.approved("10.20.30.40", 8443) == ("10.20.30.40", 8443)


def test_a_client_reaches_the_approved_address_through_the_relay_and_the_bytes_are_counted(running: tuple[netrelay.Relay, list[tuple[str, int]], list[bytes]]) -> None:
    box, dials, seen = running
    assert _ask(box.port, b"hello\n") == b"HELLO\n"
    assert seen == [b"hello\n"]
    assert len(dials) == 1
    deadline = time.monotonic() + 5
    while (box.counts()["from_target"] < 6 or box.counts()["to_target"] < 6) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert box.counts() == {"connections": 1, "refused": 0, "failed": 0, "local": 0, "to_target": 6, "from_target": 6}


def test_the_relay_dials_only_the_approved_address_whatever_a_client_sends(running: tuple[netrelay.Relay, list[tuple[str, int]], list[bytes]]) -> None:
    box, dials, seen = running
    # A client may write anything; the relay reads none of it as an address. Each connection is one dial to the
    # approved address and port, the same every time.
    for line in (b"CONNECT 198.51.100.9:22 HTTP/1.1\n", b"\x05\x01\x00\n", b"GET http://198.51.100.9/ HTTP/1.1\n"):
        _ask(box.port, line)
    target = dials[0]
    assert target[0] == "127.0.0.1"
    assert dials == [target] * 3
    assert len(seen) == 3


def _nodelay(sock: socket.socket) -> bool:
    return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0


def test_the_relays_own_dial_sets_tcp_nodelay() -> None:
    # Decision 2 A: the relay adds no Nagle hold of its own to a race burst, so the socket it
    # dials carries TCP_NODELAY, read back here.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    try:
        sock = netrelay.dial("127.0.0.1", srv.getsockname()[1])
        try:
            assert _nodelay(sock)
        finally:
            sock.close()
    finally:
        srv.close()


def test_the_relay_sets_tcp_nodelay_on_the_socket_it_accepts_and_the_one_it_dials() -> None:
    # Both of the relay's sockets for one connection, read back while the connection is open: the client's, which the
    # relay accepted, and the target's, which it dialled. A target that holds the connection keeps both live.
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    release = threading.Event()

    def hold() -> None:
        try:
            conn, _ = srv.accept()
        except OSError:
            return
        with conn:
            release.wait(10)

    threading.Thread(target=hold, daemon=True).start()
    box = netrelay.Relay("127.0.0.1", srv.getsockname()[1], listen_port=0)
    box.open()
    serving = threading.Thread(target=box.serve, daemon=True)
    serving.start()
    client = socket.create_connection(("127.0.0.1", box.port), timeout=5)
    try:
        deadline = time.monotonic() + 5
        live: list[socket.socket] = []
        while time.monotonic() < deadline:
            with box._lock:
                live = list(box._live)
            if len(live) == 2:
                break
            time.sleep(0.02)
        assert len(live) == 2, live
        assert all(_nodelay(sock) for sock in live)
    finally:
        release.set()
        client.close()
        box.close()
        serving.join(timeout=5)
        srv.close()


def test_the_relay_never_shares_its_port_with_another_listener() -> None:
    # Taken by another socket first: the relay refuses and never moves to another port. It sets SO_REUSEADDR alone, so
    # it can bind over its last call's TIME_WAIT, never SO_REUSEPORT, which would let two live
    # listeners share 127.0.0.1:60023. On macOS SO_REUSEADDR lets a bind to 127.0.0.1 sit beside a wildcard listener on
    # the same port; the run loop reads the port's holders after the relay is ready and refuses that
    # (daemons.relay_port_refusal).
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind(("127.0.0.1", 0))
    holder.listen()
    taken = holder.getsockname()[1]
    try:
        box = netrelay.Relay(GLOBAL, 443, listen_port=taken)
        with pytest.raises(netrelay.RelayError, match=f"127.0.0.1:{taken} is taken"):
            box.open()
    finally:
        holder.close()
    source = (ROOT / "src" / "knight" / "netrelay.py").read_text(encoding="utf-8")
    assert "socket.SO_REUSEPORT" not in source and source.count("socket.SO_REUSEADDR") == 1


def test_the_relay_binds_its_port_again_while_its_last_calls_connection_is_in_time_wait() -> None:
    # Found by the Mac's live egress run: the relay closes its side of a connection first, so its port
    # holds a TIME_WAIT for about 30 s after a call, and without SO_REUSEADDR the next off-lab call's relay was refused.
    srv, port, _seen, _ = _echo_server()
    first = netrelay.Relay("127.0.0.1", port, listen_port=0)
    first.open()
    held = first.port
    serving = threading.Thread(target=first.serve, daemon=True)
    serving.start()
    try:
        client = socket.create_connection(("127.0.0.1", held), timeout=5)
        client.sendall(b"one\n")
        assert client.recv(64) == b"ONE\n"
        # The relay ends first, as a call's close ends it, so the TIME_WAIT is on the relay's own port.
        first.close()
        serving.join(timeout=5)
        client.close()
        second = netrelay.Relay("127.0.0.1", port, listen_port=held)
        second.open()
        assert second.port == held
        second.close()
    finally:
        first.close()
        srv.close()


def test_the_relay_holds_at_most_max_open_connections_and_counts_the_rest_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netrelay, "MAX_OPEN", 1)
    held = threading.Event()
    release = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen()

    def hold() -> None:
        conn, _ = srv.accept()
        held.set()
        release.wait(5)
        conn.close()

    threading.Thread(target=hold, daemon=True).start()
    box = netrelay.Relay("127.0.0.1", srv.getsockname()[1], listen_port=0)
    box.open()
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    try:
        first = socket.create_connection(("127.0.0.1", box.port), timeout=5)
        assert held.wait(5)
        second = socket.create_connection(("127.0.0.1", box.port), timeout=5)
        second.settimeout(5)
        assert second.recv(1) == b""  # closed at once, never dialed
        deadline = time.monotonic() + 5
        while box.counts()["refused"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert box.counts()["refused"] == 1 and box.counts()["connections"] == 1
        first.close()
        second.close()
    finally:
        release.set()
        box.close()
        t.join(timeout=5)
        srv.close()


def test_a_dial_that_fails_is_counted_apart_from_the_connections_carried() -> None:
    # A failed dial closed the client with no count of its own and stayed in `connections`, which
    # the docs call connections carried, so the tool saw a dead target as the target's doing and nothing said so.
    def refused(address: str, port: int) -> socket.socket:
        raise ConnectionRefusedError(61, "Connection refused")

    box = netrelay.Relay("127.0.0.1", 9, listen_port=0, dial=refused)
    box.open()
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    try:
        client = socket.create_connection(("127.0.0.1", box.port), timeout=5)
        client.settimeout(5)
        assert client.recv(1) == b""
        deadline = time.monotonic() + 5
        while box.counts()["failed"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert box.counts() == {"connections": 0, "refused": 0, "failed": 1, "local": 0, "to_target": 0, "from_target": 0}
        client.close()
    finally:
        box.close()
        t.join(timeout=5)


def test_the_command_line_refuses_before_any_listener_and_says_why(home: Path) -> None:
    proc = _start(home, "127.0.0.1", "443", "--listen-port", "0")
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == netrelay.EXIT_REFUSED
    event = json.loads(out.splitlines()[0])
    assert event["event"] == "refused" and "names this machine" in event["reason"]


def test_the_command_line_closes_on_its_close_line_and_frees_its_port(home: Path) -> None:
    proc = _start(home, GLOBAL, "443", "--listen-port", "0")
    port = int(_ready(proc)["port"])  # type: ignore[call-overload]
    assert not _free(port)
    out, _ = proc.communicate("close\n", timeout=60)
    assert proc.returncode == 0
    closed = json.loads(out.splitlines()[-1])
    assert closed == {"event": "closed", "connections": 0, "refused": 0, "failed": 0, "local": 0, "to_target": 0, "from_target": 0}
    assert _free(port)


# The handler main() installs for SIGTERM and SIGINT called close(), which takes the lock serve()
# holds, so a signal landing inside that block hung the relay with its listener open (the reader forced it, and
# measured 402 of 42,282 signals landing there under an accept flood). The handler only marks the relay stopped; the
# accept loop sees it within POLL_SECONDS and main() closes the relay outside the signal. The child below raises the
# signal at the one moment that hung it, while serve() holds the lock, with stand-in sockets and no network.
SIGNAL_IN_THE_LOCK = r"""
import faulthandler, os, signal, sys
from knight import netrelay

class Sock:
    def settimeout(self, t): pass
    def setsockopt(self, *a): pass
    def shutdown(self, how): pass
    def close(self): pass

class Listener:
    def __init__(self): self.n = 3
    def accept(self):
        if self.n <= 0:
            raise TimeoutError()
        self.n -= 1
        return Sock(), None
    def close(self): self.n = 0
    def getsockname(self): return ("127.0.0.1", 1)

def no_dial(address, port):
    raise OSError("no network here")

box = netrelay.Relay("192.0.2.1", 9, dial=no_dial)
box._listener = Listener()
handler = netrelay.on_signal(box)
signal.signal(signal.SIGTERM, handler)
real = box._stop

class Stop:
    def is_set(self):
        if box._lock.locked():
            os.kill(os.getpid(), signal.SIGTERM)
        return real.is_set()
    def set(self): real.set()

box._stop = Stop()
faulthandler.dump_traceback_later(8, exit=True)
box.serve()
box.close()
print("closed cleanly", flush=True)
"""


def test_a_signal_landing_while_serve_holds_its_lock_ends_the_relay_and_never_hangs_it(home: Path) -> None:
    proc = subprocess.run([sys.executable, "-B", "-c", SIGNAL_IN_THE_LOCK], capture_output=True, text=True, timeout=60,
                          env=childenv.child_env(home), cwd=ROOT, check=False)
    assert proc.returncode == 0 and proc.stdout.strip() == "closed cleanly", (proc.returncode, proc.stdout, proc.stderr[-2000:])
    # The handler marks the relay stopped and does nothing else: it takes no lock and closes nothing.
    box = netrelay.Relay("192.0.2.1", 9)
    netrelay.on_signal(box)(signal.SIGTERM, None)
    # A plain attribute, never the Event, whose own lock serve() may hold.
    assert box._signalled is True and not box._stop.is_set() and box._listener is None
    source = (ROOT / "src" / "knight" / "netrelay.py").read_text(encoding="utf-8")
    assert "signal.signal(signal.SIGTERM, on_signal(box))" in source and "signal.signal(signal.SIGINT, on_signal(box))" in source


SIGNAL_IN_THE_EVENTS_LOCK = r"""
import errno, faulthandler, os, signal
from knight import netrelay


class Listener:
    def accept(self):
        raise ConnectionAbortedError(errno.ECONNABORTED, "Software caused connection abort")
    def close(self): pass
    def getsockname(self): return ("127.0.0.1", 1)


box = netrelay.Relay("192.0.2.1", 9)
box._listener = Listener()
signal.signal(signal.SIGTERM, netrelay.on_signal(box))
cond = box._stop._cond
real_wait = cond.wait
fired = []


def wait(timeout=None):
    if not fired:
        fired.append(1)
        os.kill(os.getpid(), signal.SIGTERM)
    return real_wait(timeout)


cond.wait = wait
faulthandler.dump_traceback_later(6, exit=True)
box.serve()
box.close()
print(netrelay.closed_line(box).get("ended"), flush=True)
"""


def test_a_signal_landing_while_serve_waits_on_its_stop_event_ends_the_relay(home: Path) -> None:
    # Event.set in the handler takes the Event's lock, which serve() holds
    # while it waits out an aborted connection, so a signal landing there hung the relay. The handler now sets a plain
    # attribute serve() polls, and the relay's closed line says it was signalled.
    proc = subprocess.run([sys.executable, "-B", "-c", SIGNAL_IN_THE_EVENTS_LOCK], capture_output=True, text=True, timeout=60,
                          env=childenv.child_env(home), cwd=ROOT, check=False)
    assert proc.returncode == 0 and proc.stdout.strip() == "signalled", (proc.returncode, proc.stdout, proc.stderr[-2000:])


def test_no_connection_is_dialled_once_the_relay_is_signalled() -> None:
    # Serve's `full` ignored the signal mark, so one more connection
    # accepted after it was dialled.
    dialled = []

    def fake_dial(address: str, port: int) -> socket.socket:
        dialled.append((address, port))
        raise OSError("no network in this test")

    box = netrelay.Relay("203.0.113.7", 443, listen_port=0, dial=fake_dial)
    box.open()
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    time.sleep(0.05)
    netrelay.on_signal(box)(signal.SIGTERM, None)
    client = socket.create_connection(("127.0.0.1", box.port), timeout=2)
    t.join(3)
    box.close()
    time.sleep(0.2)
    client.close()
    assert dialled == []


def test_the_relay_ends_itself_at_its_wall_clock_deadline() -> None:
    # A timer counts monotonic time, which stops while a Mac sleeps; the relay's own poll loop
    # also compares the wall clock to the call's deadline, and its closed line says why it ended.
    box = netrelay.Relay("203.0.113.7", 443, listen_port=0, deadline=time.time() + 0.5)
    box.open()
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    t.join(5)
    try:
        assert not t.is_alive() and netrelay.closed_line(box).get("ended") == netrelay.DEADLINE
    finally:
        box.close()
    argv = netrelay.sandboxed_argv("203.0.113.7", 443, deadline=1766300000.5)
    assert argv[-2:] == ["--deadline", "1766300000.5"] and "--deadline" not in netrelay.sandboxed_argv("203.0.113.7", 443)


def test_the_command_line_hands_its_deadline_to_the_relay(monkeypatch: pytest.MonkeyPatch) -> None:
    # The wall-clock deadline at its last hop, the relay's own command line.
    seen: dict[str, object] = {}

    class Relay:
        def __init__(self, address: str, port: int, **kw: object) -> None:
            seen.update(kw)

        def open(self) -> None:
            raise netrelay.RelayError("stood in: nothing binds")

    monkeypatch.setattr(netrelay, "approved", lambda address, port: ("203.0.113.7", 443))
    monkeypatch.setattr(netrelay, "Relay", Relay)
    assert netrelay.main(["203.0.113.7", "443", "--listen-port", "0", "--deadline", "1766300000.5"]) == netrelay.EXIT_TAKEN
    assert seen["deadline"] == 1766300000.5


def test_a_connection_accepted_past_the_deadline_is_refused_and_never_dialled() -> None:
    # `full` includes the deadline, so one connection the listener hands over after it is
    # refused, not dialled.
    dialled = []

    def fake_dial(address: str, port: int) -> socket.socket:
        dialled.append((address, port))
        raise OSError("no network in this test")

    box = netrelay.Relay("203.0.113.7", 443, dial=fake_dial, deadline=time.time() + 0.2)
    a, b = socket.socketpair()

    class Late:
        n = 0

        def accept(self) -> tuple[socket.socket, object]:
            Late.n += 1
            if Late.n == 1:
                time.sleep(0.4)  # the deadline passes while the connection is being accepted
                return a, None
            box._stop.set()
            raise OSError(9, "Bad file descriptor")

    box._listener = Late()  # type: ignore[assignment]
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    t.join(5)
    b.close()
    assert dialled == [] and box.counts()["refused"] == 1


class _Accepts:
    """A listener whose accept() raises each error it is given in turn, then says the relay was closed."""

    def __init__(self, box: netrelay.Relay, errors: list[OSError]) -> None:
        self.box, self.errors, self.calls = box, errors, 0

    def accept(self) -> tuple[socket.socket, object]:
        self.calls += 1
        if self.errors:
            raise self.errors.pop(0)
        self.box._stop.set()
        raise OSError(9, "Bad file descriptor")


def _serving(errors: list[OSError]) -> tuple[netrelay.Relay, _Accepts]:
    box = netrelay.Relay("203.0.113.7", 443)
    accepts = _Accepts(box, errors)
    box._listener = accepts  # type: ignore[assignment]
    done = threading.Thread(target=box.serve, daemon=True)
    done.start()
    done.join(10)
    assert not done.is_alive()
    return box, accepts


def test_an_aborted_connection_does_not_end_the_relay() -> None:
    # serve() broke on any OSError from accept(), so one connection a client
    # aborted (ECONNABORTED, which macOS's accept(2) gives) ended the route for the whole call, unsaid. An error that
    # concerns one connection, or a brief lack of descriptors or buffers, is waited out and the relay goes on.
    box, accepts = _serving([ConnectionAbortedError(errno.ECONNABORTED, "Software caused connection abort"),
                             OSError(errno.EMFILE, "Too many open files"), InterruptedError(errno.EINTR, "Interrupted system call")])
    assert accepts.calls == 4 and box.ended is None


def test_a_listener_that_fails_otherwise_ends_the_relay_and_says_why() -> None:
    box, accepts = _serving([OSError(errno.EINVAL, "Invalid argument")])
    assert accepts.calls == 1 and box.ended is not None and "EINVAL" in box.ended
    assert netrelay.closed_line(box) == {"event": "closed", **box.counts(), "ended": box.ended}
    # A relay that ended because it was told to says nothing more than its counts.
    told, _ = _serving([])
    assert told.ended is None and netrelay.closed_line(told) == {"event": "closed", **told.counts()}


def test_the_command_line_closes_on_sigterm(home: Path) -> None:
    proc = _start(home, GLOBAL, "443", "--listen-port", "0")
    port = int(_ready(proc)["port"])  # type: ignore[call-overload]
    proc.send_signal(signal.SIGTERM)
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 0
    assert json.loads(out.splitlines()[-1])["event"] == "closed"
    assert _free(port)


def test_the_command_line_closes_on_sigterm_while_its_run_loop_still_holds_the_pipe(home: Path) -> None:
    # A halt signals a relay whose run loop still lives, so its input stays open and the
    # watcher thread is still blocked reading it when the main thread ends. The relay ends cleanly all the same.
    proc = _start(home, GLOBAL, "443", "--listen-port", "0")
    port = int(_ready(proc)["port"])  # type: ignore[call-overload]
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=30) == 0
    assert proc.stdout is not None and proc.stdin is not None
    assert json.loads(proc.stdout.read().splitlines()[-1])["event"] == "closed"
    proc.stdin.close()
    assert _free(port)


HOLDER = '''\
import subprocess, sys, time
# The run loop's stand-in: start the relay with its pipe, say the relay's pid and port, then wait to be killed.
proc = subprocess.Popen([sys.executable, "-B", "-m", "knight.netrelay", sys.argv[1], "443", "--listen-port", "0"],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
print(proc.pid, proc.stdout.readline().strip(), flush=True)
time.sleep(600)
'''


def test_a_relay_whose_run_loop_dies_closes_and_frees_its_port(home: Path, tmp_path: Path) -> None:
    # Halt with a dead run loop: the run loop that started the relay is killed with SIGKILL,
    # so no finally runs and no close line is written. The relay's end of the pipe closes with it, and the relay ends.
    script = tmp_path / "holder.py"
    script.write_text(HOLDER, encoding="utf-8")
    parent = subprocess.Popen([sys.executable, "-B", str(script), GLOBAL], stdout=subprocess.PIPE, text=True,
                              env=childenv.child_env(home), cwd=ROOT)
    assert parent.stdout is not None
    pid_text, ready = parent.stdout.readline().split(" ", 1)
    pid, port = int(pid_text), int(json.loads(ready)["port"])
    assert not _free(port)
    parent.send_signal(signal.SIGKILL)
    parent.wait(timeout=30)
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        # A child whose parent died is reaped by init; until then it may show as a zombie, which holds no port.
        if _free(port) and _state(pid) in ("Z", ""):
            break
        time.sleep(0.05)
    else:
        os.kill(pid, signal.SIGKILL)
        pytest.fail(f"the relay {pid} still runs 20 s after its run loop died")
    assert _free(port)


def _state(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except (OSError, IndexError):
        return ""


def _rules(text: str) -> list[str]:
    """The profile's rule lines: every line that is not a comment or blank."""
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith(";")]


def test_the_relays_own_sandbox_profile_denies_by_default_and_opens_only_its_listener_and_the_approved_port() -> None:
    # The relay runs under its own profile, required. Deny by default; outbound TCP to the
    # call's approved port only, given as a profile parameter; the one loopback listener; no file writes; no process
    # start. Whether macOS's sandbox takes the port as a parameter can only be shown on a Mac.
    rules = _rules(PROFILE.read_text(encoding="utf-8"))
    assert rules[0] == "(version 1)"
    assert rules[1] == "(deny default)"
    assert "(allow default)" not in rules
    outbound = [r for r in rules if r.startswith("(allow network-outbound")]
    assert outbound == ['(allow network-outbound (remote tcp (string-append "*:" (param "PORT"))))']
    listener = [r for r in rules if r.startswith(("(allow network-bind", "(allow network-inbound"))]
    assert listener == [f'(allow network-bind (local tcp "localhost:{netrelay.RELAY_PORT}"))',
                        f'(allow network-inbound (local tcp "localhost:{netrelay.RELAY_PORT}"))']
    assert not [r for r in rules if r.startswith("(allow file-write")]
    assert "(deny file-write*)" in rules
    # No process start: sandbox-exec's own exec of the one Python that runs the relay is the only process rule, and
    # the relay may never fork. Nothing else is started under this profile.
    assert [r for r in rules if r.startswith("(allow process")] == ['(allow process-exec (literal (param "PYTHON")))']
    assert "(deny process-fork)" in rules
    # Every allow is one of the named few; anything else must be added here on purpose.
    allowed = {r.split(" ", 2)[1].rstrip(")") for r in rules if r.startswith("(allow ")}
    assert allowed <= {"network-outbound", "network-bind", "network-inbound", "file-read*", "sysctl-read",
                       "process-exec", "signal"}


def _one_dial(box: netrelay.Relay) -> dict[str, int]:
    """Open one connection to `box`, read its close, and give the counts once its dial is counted."""
    t = threading.Thread(target=box.serve, daemon=True)
    t.start()
    try:
        client = socket.create_connection(("127.0.0.1", box.port), timeout=5)
        client.settimeout(5)
        assert client.recv(1) == b""
        client.close()
        deadline = time.monotonic() + 5
        while box.counts()["failed"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        return box.counts()
    finally:
        box.close()
        t.join(timeout=5)


# A dial that failed for a cause on the Mac (no route, network down) is counted apart from
# the target's own refusal, so the run loop can fail a call whose every dial failed here.
@pytest.mark.parametrize(("error", "local"), [(errno.ENETUNREACH, 1), (errno.ENETDOWN, 1), (errno.EADDRNOTAVAIL, 1),
                                              (errno.ECONNREFUSED, 0), (errno.ETIMEDOUT, 0), (errno.EHOSTUNREACH, 0)])
def test_a_dial_that_failed_on_this_machine_is_counted_local(error: int, local: int) -> None:
    def failing(address: str, port: int) -> socket.socket:
        raise OSError(error, os.strerror(error))

    box = netrelay.Relay("127.0.0.1", 9, listen_port=0, dial=failing)
    box.open()
    assert _one_dial(box) == {"connections": 0, "refused": 0, "failed": 1, "local": local, "to_target": 0, "from_target": 0}


# The Mac's own addresses and gateways were judged at the start alone;
# a Mac that joined another network while the call ran could carry the guest to its own services or its router. The
# relay asks again before its dials, its answer kept RECHECK_SECONDS, and ends with the reason on a hit.
def test_a_relay_whose_approved_address_became_this_machines_ends_with_the_reason_before_any_dial() -> None:
    dialled: list = []

    def dial(address: str, port: int) -> socket.socket:
        dialled.append(address)
        raise ConnectionRefusedError(61, "Connection refused")

    def now_ours() -> None:
        raise netrelay.RelayError("'198.51.100.20' is this machine's own address")

    box = netrelay.Relay("198.51.100.20", 443, listen_port=0, dial=dial, recheck=now_ours)
    box.open()
    counts = _one_dial(box)
    assert dialled == [] and counts["failed"] == 1 and counts["local"] == 0
    assert box.ended is not None and "this machine's own address" in box.ended
    assert netrelay.closed_line(box)["ended"] == box.ended


def test_the_relay_asks_again_at_most_once_per_recheck_window() -> None:
    asked: list = []
    box = netrelay.Relay("198.51.100.20", 443, listen_port=0, recheck=lambda: asked.append(1))
    assert box._asked_again() is None and box._asked_again() is None and asked == [1]


def test_a_recheck_that_cannot_be_answered_refuses() -> None:
    def broken() -> None:
        raise OSError(5, "Input/output error")

    box = netrelay.Relay("198.51.100.20", 443, listen_port=0, recheck=broken)
    said = box._asked_again()
    assert said is not None and "could not be judged again" in said


def test_approved_and_the_recheck_judge_this_machine_by_the_same_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(netrelay, "own_addresses", lambda: frozenset({ipaddress.IPv4Address("198.51.100.20")}))
    monkeypatch.setattr(netrelay, "default_gateways", lambda: frozenset({ipaddress.IPv4Address("198.51.100.1")}))
    for address in ("198.51.100.20", "198.51.100.1"):
        with pytest.raises(netrelay.RelayError):
            netrelay.not_this_machine(address)
    netrelay.not_this_machine("198.51.100.30")
