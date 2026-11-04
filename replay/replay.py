#!/usr/local/bin/python
"""Knight's replay tool, run inside the hardened replay image.

One run resends one request a scanner observed, a GET or a HEAD, to the one
address and port the gate approved, --sends times (the profile's sends input,
3 by default), --gap seconds apart, and prints what came back. One request may
also be replayed as several runs of one send each: --ordinal says which of
them this run is, and a run whose ordinal is above 1 waits --gap seconds
before its first send, so the sends stay spaced as one run spaces them. The
verifier judges the replies against a fixed table of criteria per scanner
rule; nothing here judges anything.

What it sends is fixed and fully known, so the harness can hash it before the
run: the request line, then exactly these headers in this order and nothing
else, no cookie and no body:

    Host: <--host-header>
    User-Agent: knight-replay (authorized security test)
    Accept: */*
    Connection: close

The Host header comes from --host-header, which the harness builds from the
approved target name or address, never from the scanner's report. The tool
checks it too: the header's host, without the brackets of an Internet Protocol
version 6 (IPv6) address, must be --target as the gate spells it (lower case,
one trailing dot removed, an address written canonically) or --address, or
the run is refused. The path must be in origin form: exactly one leading
slash, every character printable ASCII (0x21 to 0x7e), and no backslash or #,
so it can never name another host. Anything out of form is refused with exit 2
before any connection. It follows no redirect: a 3xx is printed like any
other reply. For https it sets
Server Name Indication to the host name and does not check the certificate,
as Knight's crawler does, since a lab or test target rarely has one a public
authority signed.

Output is JSON Lines on stdout, one line per send: `send` (from 1),
`request_sha256` of the exact bytes written (null when the request was not
written whole), `status`, `headers` as [name, value] pairs in arrival order,
`body_b64` (at most MAX_BODY bytes) with `body_truncated`, `started`, and
`error` when the send failed. A watchdog ends each send at its deadline
however slowly the target drips bytes, and what arrived is kept. The harness
parses the lines (src/knight/parse.py, replay_v1) and keeps header values
only for the names the criteria read.

Standard library only, so nothing is installed in the image.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
from datetime import UTC, datetime

USER_AGENT = "knight-replay (authorized security test)"
MAX_BODY = 1024 * 1024  # bytes kept from one reply; a longer reply is cut there and marked body_truncated
DEADLINE_SECONDS = 20  # one send, however slowly the target answers; the profile gives the container 120
SOCKET_SECONDS = 10  # one socket operation
MAX_SENDS = 3  # also the highest --ordinal, since one request is at most this many one-send runs
MAX_GAP = 10
MAX_PATH = 1024  # the longest path and query the ZAP parser keeps
# Origin form: one leading slash and no second, printable ASCII only, no backslash (some servers read it as a slash)
# and no # (a fragment never goes on the wire).
PATH = re.compile(r"/(?!/)[\x21\x22\x24-\x5b\x5d-\x7e]*")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::([1-9][0-9]{0,4}))?")


class Pinned(http.client.HTTPConnection):
    """A connection to one fixed address and port that keeps every byte it writes, so the request can be hashed."""

    def __init__(self, address: str, port: int, sni: str | None, context: ssl.SSLContext | None, deadline: float) -> None:
        super().__init__(address, port, timeout=SOCKET_SECONDS)
        self._address, self._port, self._sni, self._tls, self._deadline = address, port, sni, context, deadline
        # The raw TCP socket, kept from the moment it exists, so the watchdog can end a slow handshake too.
        self.raw: socket.socket | None = None
        self.written = bytearray()

    def connect(self) -> None:
        wait = max(0.01, min(SOCKET_SECONDS, self._deadline - time.monotonic()))
        self.raw = socket.create_connection((self._address, self._port), wait)
        # The connect wait above is only for the connect; each later read or write gets the full socket timeout,
        # and the watchdog ends the send at its deadline.
        self.raw.settimeout(SOCKET_SECONDS)
        self.sock = self.raw if self._tls is None else self._tls.wrap_socket(self.raw, server_hostname=self._sni)

    def send(self, data: bytes) -> None:
        super().send(data)
        self.written += data


def tls_context() -> ssl.SSLContext:
    """TLS with no certificate check: the target's name goes out as SNI, and the egress guard holds the address."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def send(n: int, a: argparse.Namespace, context: ssl.SSLContext | None) -> dict:
    """One send. Whatever arrived before the deadline is kept: the status line, the headers and the body read so far."""
    out: dict = {"send": n, "request_sha256": None, "status": None, "headers": [], "body_b64": "", "body_truncated": False,
                 "started": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
    deadline = time.monotonic() + DEADLINE_SECONDS
    conn = Pinned(a.address, a.port, a.sni, context, deadline)
    cut = threading.Event()

    def watchdog() -> None:
        # A reply that drips one byte at a time never trips the socket timeout; this ends it at the deadline,
        # during the connection and the handshake too, through the raw socket.
        cut.set()
        for sock in (conn.raw, conn.sock):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    timer = threading.Timer(DEADLINE_SECONDS, watchdog)
    timer.daemon = True
    timer.start()
    data = bytearray()
    try:
        conn.connect()
        if cut.is_set():
            raise TimeoutError("cut off before the request was sent")
        conn.putrequest(a.method, a.path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", a.host_header)
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Accept", "*/*")
        conn.putheader("Connection", "close")
        conn.endheaders()
        out["request_sha256"] = hashlib.sha256(bytes(conn.written)).hexdigest()
        resp = conn.getresponse()
        out["status"] = resp.status
        out["headers"] = [[k, v] for k, v in resp.getheaders()]
        while chunk := resp.read1(65536):
            data += chunk
            if len(data) > MAX_BODY:
                out["body_truncated"] = True
                break
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as exc:
        if not cut.is_set() and time.monotonic() < deadline:
            out["error"] = f"{type(exc).__name__}: {exc}"[:300]
    finally:
        timer.cancel()
        conn.close()
    if (cut.is_set() or time.monotonic() >= deadline) and "error" not in out:
        out["error"] = f"the reply took longer than the {DEADLINE_SECONDS} second deadline for one send and was cut off"
    out["body_b64"] = base64.b64encode(bytes(data[:MAX_BODY])).decode("ascii")
    return out


def gate_spelling(target: str) -> str:
    """A target as the gate spells it, as the harness's records.canonical_target does: lower case, one trailing dot
    removed, an IP address canonical and an IPv4-mapped IPv6 address read as its IPv4 address."""
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def arguments(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="replay.py")
    ap.add_argument("--address", required=True)
    ap.add_argument("--host-header", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--scheme", required=True, choices=("http", "https"))
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--method", required=True, choices=("GET", "HEAD"))
    ap.add_argument("--path", required=True)
    ap.add_argument("--sends", required=True, type=int)
    ap.add_argument("--gap", required=True, type=float)
    ap.add_argument("--ordinal", type=int, default=1)
    a = ap.parse_args(argv)
    try:
        ip = ipaddress.ip_address(a.address)
    except ValueError:
        ap.error("--address must be an IP address")
    if str(ip) != a.address:
        ap.error(f"--address must be written as {ip}")
    if not 1 <= a.port <= 65535:
        ap.error("--port must be from 1 to 65535")
    if len(a.path) > MAX_PATH or not PATH.fullmatch(a.path):
        ap.error("--path must be in origin form: one leading slash, printable ASCII, no backslash and no #")
    if not 1 <= a.sends <= MAX_SENDS:
        ap.error(f"--sends must be from 1 to {MAX_SENDS}")
    if not 0 <= a.gap <= MAX_GAP:
        ap.error(f"--gap must be from 0 to {MAX_GAP} seconds")
    if not 1 <= a.ordinal <= MAX_SENDS:
        ap.error(f"--ordinal must be from 1 to {MAX_SENDS}")
    m = HOST_HEADER.fullmatch(a.host_header)
    if m is None:
        ap.error("--host-header must be a lower-case name or an IP address, with :port when the port is not the scheme's")
    host, given = m.group(1), m.group(2)
    if given is not None and int(given) != a.port:
        ap.error("--host-header names another port than --port")
    a.sni = None
    if host.startswith("["):
        try:
            v6 = ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            ap.error("--host-header holds an IPv6 address that does not parse")
        if f"[{v6}]" != host:
            ap.error(f"--host-header must write the address as [{v6}]")
    else:
        try:
            v4 = ipaddress.IPv4Address(host)
        except ValueError:
            if not NAME.fullmatch(host):
                ap.error("--host-header must be a lower-case DNS name or an IP address")
            a.sni = host
        else:
            if str(v4) != host:
                ap.error(f"--host-header must write the address as {v4}")
    # The header names the approved target or the approved address and nothing else, whatever the port.
    bare = host[1:-1] if host.startswith("[") else host
    if bare not in (gate_spelling(a.target), a.address):
        ap.error("--host-header must name the approved target, --target as the gate spells it, or --address")
    return a


def main(argv: list[str]) -> int:
    a = arguments(argv)
    context = tls_context() if a.scheme == "https" else None
    for n in range(1, a.sends + 1):
        # A later run of a request split into one-send runs waits the gap before its first send too.
        if n > 1 or a.ordinal > 1:
            time.sleep(a.gap)
        print(json.dumps(send(n, a, context)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
