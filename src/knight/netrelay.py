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
127.0.0.1 alone and sets no option that would let another listener share its port. A port that is taken is a refusal,
never a move to another port. It ends on a `close` line, on SIGTERM or SIGINT, and when its standard input reaches its
end. Its input is a pipe from the run loop that started it, so a run loop that dies, even by SIGKILL, ends the relay
too. On macOS it runs under its own sandbox profile, vm/sandbox-netrelay.sb: deny by default, outbound TCP to the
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
import ipaddress
import json
import signal
import socket
import sys
import threading
from collections.abc import Callable
from types import FrameType

from knight import guard

# The one loopback port the relay listens on and knight-net's run profile opens (plan D, decision 3): next to Lima's
# pinned SSH forwarder port, 60022. vm/sandbox-netrelay.sb names the same number, and tests/test_netrelay.py reads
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
EXIT_REFUSED = 2
EXIT_TAKEN = 3


class RelayError(Exception):
    """The relay was refused: an address or port it may not dial, or a port it cannot hold alone."""


def approved(address: object, port: object) -> tuple[str, int]:
    """The address in its one spelling and the port, when the relay may dial them; a RelayError naming why otherwise.

    The address is exactly one literal by the guard's own rule (guard.one_literal: no name, prefix, list, range, zone
    or mapped form). It must be IPv4, because the turn sends it to Lima's host alias, which is IPv4. It must not be in
    Lima's user-mode network, and run.literal_refusal must pass it with no daemon to ask: no loopback and nothing on
    the never-connect list. The run loop asks the daemon's own networks before it starts the relay. The port is one
    whole number from 1 to 65535, never text, a bool or a float.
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
    return canonical, port


def dial(address: str, port: int) -> socket.socket:
    """One TCP connection to `address`, an IPv4 literal, at `port`, with no name lookup; OSError when it fails."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(CONNECT_SECONDS)
        sock.connect((address, port))
        sock.settimeout(None)
    except BaseException:
        sock.close()
        raise
    return sock


class Relay:
    """One call's relay: a listener on LISTEN and one port, and a dial to one address and port for each connection.

    The caller approves `address` and `port` first (approved()); the relay itself never chooses a destination. `dial`
    is the one function that opens a connection to the target, which a test may wrap.
    """

    def __init__(self, address: str, port: int, *, listen_port: int = RELAY_PORT,
                 dial: Callable[[str, int], socket.socket] = dial) -> None:
        self.address = address
        self.to = port
        self._listen_port = listen_port
        self._dial = dial
        self._listener: socket.socket | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._live: set[socket.socket] = set()
        self._carrying = 0
        self._threads: list[threading.Thread] = []
        self._counts = {"connections": 0, "refused": 0, "to_target": 0, "from_target": 0}

    @property
    def port(self) -> int:
        """The port the listener holds (RELAY_PORT unless a test asked for another)."""
        if self._listener is None:
            raise RelayError("the relay is not listening")
        return int(self._listener.getsockname()[1])

    def counts(self) -> dict[str, int]:
        """Connections carried, connections refused for MAX_OPEN, and bytes each way, so far."""
        with self._lock:
            return dict(self._counts)

    def open(self) -> None:
        """Listen on LISTEN at the port, alone: a port another socket holds is a RelayError, never another port."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((LISTEN, self._listen_port))
            sock.listen(MAX_OPEN)
            sock.settimeout(POLL_SECONDS)
        except OSError as exc:
            sock.close()
            raise RelayError(f"{LISTEN}:{self._listen_port} is taken or cannot be held ({exc.strerror or exc}); the relay never moves to another port") from None
        self._listener = sock

    def serve(self) -> None:
        """Accept and carry connections until close(); returns once the listener is closed."""
        listener = self._listener
        if listener is None:
            raise RelayError("the relay is not listening")
        while not self._stop.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with self._lock:
                full = self._carrying >= MAX_OPEN or self._stop.is_set()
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

    def _carry(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(None)
            try:
                upstream = self._dial(self.address, self.to)
            except OSError:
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
        """Stop accepting, close the listener and every connection; safe to call twice and from a signal handler."""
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m knight.netrelay", description="one off-lab knight-net call's relay")
    parser.add_argument("address")
    parser.add_argument("port")
    parser.add_argument("--listen-port", type=int, default=RELAY_PORT)
    args = parser.parse_args(argv)
    port: object = int(args.port) if args.port.isascii() and args.port.isdigit() else args.port
    try:
        address, to = approved(args.address, port)
    except RelayError as exc:
        _say({"event": "refused", "reason": str(exc)})
        return EXIT_REFUSED
    box = Relay(address, to, listen_port=args.listen_port)
    try:
        box.open()
    except RelayError as exc:
        _say({"event": "refused", "reason": str(exc)})
        return EXIT_TAKEN

    def stop(signum: int, frame: FrameType | None) -> None:
        box.close()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    threading.Thread(target=_watch, args=(box,), daemon=True).start()
    _say({"event": "ready", "listen": f"{LISTEN}:{box.port}", "port": box.port, "to": f"{address}:{to}"})
    box.serve()
    box.close()
    _say({"event": "closed", **box.counts()})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
