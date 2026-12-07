"""The net relay: one approved IPv4 address and port per call, on one loopback port.

An off-lab knight-net call reaches its target only through this relay on the Mac, outside the VM and its sandbox. These
tests hold its approval (one IPv4 literal, never a name, a prefix, IPv6 or an address no target off the lab can be),
that it dials only the approved address whatever a client sends, that it never shares its port, that it closes when
told, on SIGTERM and when the run loop that started it dies, and the text of its own sandbox profile
(vm/sandbox-netrelay.sb). No Docker, no VM and no resolver: every socket here is on this machine's
loopback, and the relay is given a loopback target only in-process, past the approval its command line makes.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

import childenv
from knight import addresses, netrelay

ROOT = Path(__file__).resolve().parent.parent
PROFILE = ROOT / "vm" / "sandbox-netrelay.sb"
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
    assert box.counts() == {"connections": 1, "refused": 0, "to_target": 6, "from_target": 6}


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


def test_the_relay_never_shares_its_port_with_another_listener() -> None:
    # Taken by another socket first: the relay refuses, never moves to another port, and sets no option that would let
    # two listeners share it (SO_REUSEADDR, SO_REUSEPORT), which on macOS lets a bind to 127.0.0.1 sit beside a
    # wildcard listener on the same port.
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
    assert "SO_REUSEADDR" not in source and "SO_REUSEPORT" not in source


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
    assert closed == {"event": "closed", "connections": 0, "refused": 0, "to_target": 0, "from_target": 0}
    assert _free(port)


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
