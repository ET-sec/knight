#!/usr/local/bin/python
"""Knight's agent fingerprint probe, run inside the hardened agent-probe image.

One run sends one GET to each path of a fixed list, in order, to the one
address and port the gate approved, and prints what it learned of each reply
as one JSON line. The list, each path's markers and its version key come from
the profile's fixed arguments (profiles/scout/agent-probe.fingerprint.yaml),
which a test ties to AGENT_PLATFORMS in src/knight/parse.py. A call sets only
the scheme and the port; no input names a path, a method, a header or a body.

What it sends is fixed: for each path, the request line, then exactly these
headers in this order and nothing else, no cookie, no credential and no body:

    Host: <--target as the gate spells it, with :port when the port is not the scheme's>
    User-Agent: knight-agent-probe (authorized security test)
    Accept: */*
    Connection: close

It connects only to --address, an IP address, never to a name, and follows no
redirect: a 3xx is reported like any other reply. A path must be in origin
form (one leading slash, printable ASCII, no backslash and no #), and every
argument is checked before any connection; anything out of form is refused
with exit 2, an IPv6 zone in --target or --address among it, as the harness
refuses one. For https it sends the target's name as Server Name Indication
and does not check the certificate, as Knight's replay tool does.

Each request is ended at its own deadline and the whole list at a total one,
however slowly the target drips bytes. It keeps at most MAX_BODY bytes of a
body and marks a longer one truncated, and refuses a header block of more than
MAX_HEADERS lines or MAX_HEADER_BYTES bytes. An interim reply (a 1xx other
than 101) is skipped and the final reply read after it, under the same header
budget. Each request starts at least one gap of the scope's per-target rate
after the one before it started, however long that one took.

Everything is judged here, inside the container: the body's SHA-256 and
length, the indices of the path's markers found in it (a substring of the
body, or a top-level key of a JSON object body with an optional exact string
value), and a version read at the path's version key that is digits and dots
of at most 32 characters. Output is JSON Lines on stdout, one line per listed
path and nothing else, with exactly the keys index, status, content_type,
challenge, body_sha256, body_length, truncated, markers and version. The
content type and the authentication challenge are closed words. No body, no
header, no error text and no URL is printed. A send that got no whole reply
(no connection, a deadline, a header block past its cap, a reply that is not
HTTP, a close before the final reply) is status 0, content_type other and challenge none, with the hash and
length of the body bytes that arrived. A path the total deadline left unsent
is printed the same way. A path counts as a reply only when its status is one
the service itself could have sent: not 0, and not a gateway status from
NO_SERVICE (429, 502, 503, 504), which a proxy in front of a starting origin
gives. When no listed path counts, the probe exits EXIT_NO_REPLY (3), so an
origin it reached nothing at, or reached only through a gateway, fails as the
tool's exit rather than ending as a finished, fingerprinted origin with no
platform. The per-path line is still printed with the status the path gave,
the gateway status among them.

Standard library only, so nothing is installed in the image. It reads no file
and no variable of the process it runs in.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
import threading
import time
from typing import Any

USER_AGENT = "knight-agent-probe (authorized security test)"
MAX_BODY = 64 * 1024  # bytes kept of one body, parse.AGENT_BODY_MAX; a longer one is cut there and marked truncated
MAX_HEADERS = 64  # header lines of one reply; past it the send failed
MAX_HEADER_BYTES = 16 * 1024  # bytes of the status line and the header block together; past it the send failed
MAX_CHUNK_LINE = 1024  # bytes of one chunk size line of a chunked body
DEADLINE_SECONDS = 10  # one request, however slowly the target answers
TOTAL_SECONDS = 90  # the whole list; the profile gives the container 120
SOCKET_SECONDS = 5  # one socket operation
# The exit code when no path got a reply the service itself could have sent (every send failed, or every reply was a
# NO_SERVICE status): the probe reached nothing or reached only a gateway, so the run loop files the call as a tool exit
# (the cap of two then governs retries) rather than as a clean, finished probe that fingerprinted the origin. It is
# outside argparse's own exit 2 and Docker's 125 to 127.
EXIT_NO_REPLY = 3
# Statuses that did not come from the service itself but from a gateway in front of it: a rate limit (429) or a bad
# gateway, a service unavailable or a gateway timeout (502, 503, 504) while the origin starts. A path that got only
# one of these is not a reply the exit decision counts, so a probe that reached a target only through a gateway exits
# EXIT_NO_REPLY and the failure cap governs retries, rather than finishing clean and reading as "nothing there". A
# genuine 400 (a plain send to a TLS port) and any other status still count: see LIMITATIONS.
NO_SERVICE = frozenset({429, 502, 503, 504})
MAX_PATHS = 24  # parse.AGENT_PATHS_MAX
MAX_PATH = 1024
MAX_MARKERS = 16  # markers of one path
MAX_MARKER = 256  # characters of one marker's text or value
MAX_VERSION = 32  # parse.AGENT_VERSION
MAX_RATE = 10000  # the scope's requests_per_second_per_target, at most
# Origin form: one leading slash and no second, printable ASCII only, no backslash (some servers read it as a slash)
# and no # (a fragment never goes on the wire).
PATH = re.compile(r"/(?!/)[\x21\x22\x24-\x5b\x5d-\x7e]*")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
MARKER = re.compile(r"[\x20-\x7e]{1,%d}" % MAX_MARKER)
VERSION_KEY = re.compile(r"[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64})?")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?\r?\n")
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,16}")
TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
PRINTABLE = re.compile(r"[\x21-\x7e]+")
NO_BODY = (204, 304)


class Failed(Exception):
    """No whole reply arrived: the send is printed as status 0. The probe prints no text of why."""


class Body:
    """The body bytes kept so far, at most MAX_BODY, and whether more arrived than that."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def add(self, piece: bytes | bytearray) -> bool:
        """Keep `piece`, up to the cap. False once the cap is passed: the rest of the body is not read."""
        room = MAX_BODY - len(self.data)
        if len(piece) > room:
            self.data += piece[:room]
            self.truncated = True
            return False
        self.data += piece
        return True


class Reader:
    """Bounded reads from one socket: a line within a byte limit, or bytes into a Body."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = bytearray()

    def more(self) -> bool:
        chunk = self.sock.recv(65536)
        self.buf += chunk
        return bool(chunk)

    def line(self, limit: int) -> bytes:
        """One line, its end included, of at most `limit` bytes; a longer line or a close before its end fails."""
        while True:
            at = self.buf.find(b"\n", 0, max(limit, 0))
            if at >= 0:
                out = bytes(self.buf[:at + 1])
                del self.buf[:at + 1]
                return out
            if len(self.buf) >= limit or not self.more():
                raise Failed

    def exactly(self, n: int, body: Body) -> bool:
        """`n` body bytes into `body`. False when the cap was passed first; a close before the n-th byte fails."""
        while n > 0:
            if not self.buf and not self.more():
                raise Failed
            piece = self.buf[:n]
            del self.buf[:n]
            n -= len(piece)
            if not body.add(piece):
                return False
        return True

    def to_close(self, body: Body) -> None:
        """Body bytes until the target closes the connection, or until the cap is passed."""
        while True:
            if self.buf:
                piece = bytes(self.buf)
                self.buf.clear()
                if not body.add(piece):
                    return
            if not self.more():
                return


def read_reply(reader: Reader, body: Body) -> tuple[int, dict[str, str]]:
    """The status and the first value of each header name, lower case, with the body read into `body`.

    An interim reply (any 1xx but 101) is skipped with its headers, and the
    final reply read after it. Every head of one exchange shares the one
    budget of MAX_HEADER_BYTES bytes and MAX_HEADERS header lines, so a
    target that sends interim replies without end fails the send, as does one
    that closes before a final reply."""
    used = 0
    count = 0
    while True:
        first = reader.line(MAX_HEADER_BYTES - used)
        used += len(first)
        m = STATUS_LINE.fullmatch(first)
        if m is None:
            raise Failed
        status = int(m.group(1))
        headers: dict[str, str] = {}
        lengths: list[str] = []
        while True:
            line = reader.line(MAX_HEADER_BYTES - used)
            used += len(line)
            if line in (b"\r\n", b"\n"):
                break
            count += 1
            if count > MAX_HEADERS:
                raise Failed
            name, colon, value = line.partition(b":")
            if not colon:
                continue
            key = name.strip().decode("latin-1").lower()
            text = value.strip().decode("latin-1")
            if key == "content-length":
                lengths += [v.strip() for v in text.split(",")]
            headers.setdefault(key, text)
        if not (100 <= status <= 199) or status == 101:
            break
    if status == 101 or status in NO_BODY:
        return status, headers
    coding = headers.get("transfer-encoding")
    if coding is not None:
        if coding.split(",")[-1].strip().lower() == "chunked":
            read_chunked(reader, body)
        else:
            reader.to_close(body)
    elif lengths:
        # Every Content-Length the reply gave must be the same whole number, or the body's end is unknown.
        if len(set(lengths)) != 1 or not lengths[0].isdigit() or not lengths[0].isascii():
            raise Failed
        reader.exactly(int(lengths[0]), body)
    else:
        reader.to_close(body)
    return status, headers


def read_chunked(reader: Reader, body: Body) -> None:
    while True:
        size = reader.line(MAX_CHUNK_LINE).split(b";", 1)[0].strip()
        if not CHUNK_SIZE.fullmatch(size):
            raise Failed
        n = int(size, 16)
        if n == 0:
            return
        if not reader.exactly(n, body):
            return
        if reader.line(MAX_CHUNK_LINE) not in (b"\r\n", b"\n"):
            raise Failed


def content_word(value: str | None) -> str:
    """The media type as a closed word: json, html, text or other."""
    media = (value or "").split(";", 1)[0].strip().lower()
    if media == "application/json" or (media.startswith("application/") and media.endswith("+json")):
        return "json"
    if media == "text/html":
        return "html"
    if media.startswith("text/"):
        return "text"
    return "other"


def challenge_word(value: str | None) -> str:
    """The first authentication scheme the challenge header names, as a closed word: basic, bearer, other or none."""
    if value is None:
        return "none"
    m = TOKEN.match(value.strip())
    scheme = m.group(0).lower() if m else ""
    return scheme if scheme in ("basic", "bearer") else "other"


def json_object(body: bytes) -> dict[str, Any] | None:
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return doc if isinstance(doc, dict) else None


def judge(body: bytes, whole: bool, markers: list[tuple[str, str, str | None]], version_key: tuple[str, ...]) -> tuple[list[int], str | None]:
    """The indices of the markers found in the body, and the version at the version key, digits and dots or None."""
    doc = json_object(body) if whole and (version_key or any(kind == "key" for kind, _, _ in markers)) else None
    found = []
    for n, (kind, text, value) in enumerate(markers):
        if kind == "substring":
            hit = text.encode("utf-8") in body
        elif doc is None:
            hit = False
        else:
            hit = text in doc if value is None else doc.get(text) == value
        if hit:
            found.append(n)
    version = None
    if doc is not None and version_key:
        at: Any = doc
        for key in version_key:
            at = at.get(key) if isinstance(at, dict) else None
        if isinstance(at, str) and len(at) <= MAX_VERSION and VERSION.fullmatch(at):
            version = at
    return found, version


def line(index: int, status: int, content: str, challenge: str, body: Body, markers: list[int], version: str | None) -> str:
    kept = bytes(body.data)
    return json.dumps({
        "index": index,
        "status": status,
        "content_type": content,
        "challenge": challenge,
        "body_sha256": hashlib.sha256(kept).hexdigest(),
        "body_length": len(kept),
        "truncated": body.truncated,
        "markers": markers,
        "version": version,
    }, separators=(",", ":"))


def failed(index: int, body: Body) -> tuple[int, str]:
    return 0, line(index, 0, "other", "none", body, [], None)


def tls_context() -> ssl.SSLContext:
    """TLS with no certificate check: the target's name goes out as the server name in the handshake, and the egress guard holds the address."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def fetch(a: argparse.Namespace, index: int, group: dict[str, Any], deadline: float, context: ssl.SSLContext | None) -> tuple[int, str]:
    """One GET of one listed path, ended at `deadline` whatever the target does, as its (status, output line); the
    status is 0 when no whole reply arrived, so the caller can tell a reply from a failed send."""
    body = Body()
    socks: list[socket.socket] = []
    cut = threading.Event()

    def watchdog() -> None:
        # A reply that drips one byte at a time never trips the socket timeout; this ends it at the deadline. The TLS
        # socket takes the raw one's file descriptor, so it is in socks before its handshake starts, and the watchdog
        # ends a slow handshake through it.
        cut.set()
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    timer = threading.Timer(max(0.0, deadline - time.monotonic()), watchdog)
    timer.daemon = True
    timer.start()
    try:
        raw = socket.create_connection((a.address, a.port), max(0.01, min(SOCKET_SECONDS, deadline - time.monotonic())))
        socks.append(raw)
        if cut.is_set():
            raise Failed
        raw.settimeout(SOCKET_SECONDS)
        sock = raw
        if context is not None:
            sock = context.wrap_socket(raw, server_hostname=a.sni, do_handshake_on_connect=False)
            socks.append(sock)
            if cut.is_set():
                raise Failed
            sock.do_handshake()
            if cut.is_set():
                raise Failed
        sock.sendall(request(group["path"], a.host))
        status, headers = read_reply(Reader(sock), body)
        if cut.is_set():
            raise Failed
    except (Failed, OSError, ValueError):
        return failed(index, body)
    finally:
        timer.cancel()
        for sock in reversed(socks):
            sock.close()
    markers, version = judge(bytes(body.data), not body.truncated, group["markers"], group["version"])
    return status, line(index, status, content_word(headers.get("content-type")), challenge_word(headers.get("www-authenticate")), body,
                        markers, version)


def request(path: str, host: str) -> bytes:
    """The request bytes. A backstop under arguments(): a path or host holding any character outside 0x21 to 0x7e
    could end the request line or the Host header early and add a header of its own, so it is never sent."""
    if not (PRINTABLE.fullmatch(path) and PRINTABLE.fullmatch(host)):
        raise Failed
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n").encode("ascii")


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


def host_header(target: str, scheme: str, port: int) -> str:
    """The Host header: the target as the gate spells it, an IPv6 address in brackets, with :port when the port is not
    the scheme's own."""
    host = gate_spelling(target)
    if ":" in host:
        host = f"[{host}]"
    return host if port == (80 if scheme == "http" else 443) else f"{host}:{port}"


class Group(argparse.Action):
    """--path starts a path's group; each marker and the version key that follow it belong to that path."""

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any, option_string: str | None = None) -> None:
        groups: list[dict[str, Any]] = namespace.groups
        if option_string == "--path":
            groups.append({"path": values, "markers": [], "version": None})
            return
        if not groups:
            parser.error(f"{option_string} must follow a --path")
        group = groups[-1]
        if option_string == "--version-key":
            if group["version"] is not None:
                parser.error("a path takes at most one --version-key")
            group["version"] = values
        elif option_string == "--key-value":
            group["markers"].append(("key", values[0], values[1]))
        else:
            group["markers"].append(("substring" if option_string == "--substring" else "key", values, None))


def arguments(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="probe.py", allow_abbrev=False)
    ap.add_argument("--address", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--scheme", required=True, choices=("http", "https"))
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--rate", required=True, type=int)
    ap.add_argument("--path", action=Group, dest="groups")
    ap.add_argument("--substring", action=Group, dest="groups")
    ap.add_argument("--key", action=Group, dest="groups")
    ap.add_argument("--key-value", action=Group, dest="groups", nargs=2)
    ap.add_argument("--version-key", action=Group, dest="groups")
    a = ap.parse_args(argv, namespace=argparse.Namespace(groups=[]))
    try:
        ip = ipaddress.ip_address(a.address)
    except ValueError:
        ap.error("--address must be an IP address")
    # An IPv6 zone is free text, which the harness refuses in a target (naming.canonical_target); str() keeps it.
    if getattr(ip, "scope_id", None):
        ap.error("--address carries an IPv6 zone, which is free text; refused")
    if str(ip) != a.address:
        ap.error(f"--address must be written as {ip}")
    if not 1 <= a.port <= 65535:
        ap.error("--port must be from 1 to 65535")
    if not 1 <= a.rate <= MAX_RATE:
        ap.error(f"--rate must be from 1 to {MAX_RATE} requests a second")
    if not a.target.isascii():
        ap.error("--target must be ASCII")
    # Checked before the gate's spelling, which would drop the zone of an IPv4-mapped address and keep any other.
    bare = a.target.lower()
    try:
        zoned = getattr(ipaddress.ip_address(bare[:-1] if bare.endswith(".") else bare), "scope_id", None)
    except ValueError:
        zoned = None
    if zoned:
        ap.error("--target carries an IPv6 zone, which is free text; refused")
    spelled = gate_spelling(a.target)
    try:
        ipaddress.ip_address(spelled)
        named = False
    except ValueError:
        if not NAME.fullmatch(spelled):
            ap.error("--target must be a DNS name or an IP address")
        named = True
    a.host = host_header(a.target, a.scheme, a.port)
    a.sni = spelled if named else None
    if not 1 <= len(a.groups) <= MAX_PATHS:
        ap.error(f"the list must hold from 1 to {MAX_PATHS} paths")
    seen = set()
    for group in a.groups:
        path = group["path"]
        if len(path) > MAX_PATH or not PATH.fullmatch(path):
            ap.error("--path must be in origin form: one leading slash, printable ASCII, no backslash and no #")
        if path in seen:
            ap.error("--path names a path the list already holds")
        seen.add(path)
        if len(group["markers"]) > MAX_MARKERS:
            ap.error(f"a path takes at most {MAX_MARKERS} markers")
        for _, text, value in group["markers"]:
            if not MARKER.fullmatch(text) or (value is not None and not MARKER.fullmatch(value)):
                ap.error(f"a marker is from 1 to {MAX_MARKER} printable ASCII characters")
        key = group["version"]
        if key is not None and not VERSION_KEY.fullmatch(key):
            ap.error("--version-key must be one JSON key, or two joined by a dot")
        group["version"] = tuple(key.split(".")) if key is not None else ()
    return a


def main(argv: list[str]) -> int:
    a = arguments(argv)
    context = tls_context() if a.scheme == "https" else None
    end = time.monotonic() + TOTAL_SECONDS
    gap = 1 / a.rate
    last: float | None = None
    replies = 0
    for index, group in enumerate(a.groups):
        # Each send starts at least a gap after the one before started, so a slow path never lets the sends after
        # it go back to back to catch up with a schedule.
        if last is not None:
            wait = last + gap - time.monotonic()
            if wait > 0:
                time.sleep(wait)
        now = last = time.monotonic()
        # A path the total deadline leaves unsent is still printed, as a send that got nothing.
        status, out = failed(index, Body()) if now >= end else fetch(a, index, group, min(now + DEADLINE_SECONDS, end), context)
        print(out, flush=True)
        # A gateway status (NO_SERVICE) came from a proxy, not the origin, so it is no more a reply than a failed send:
        # the per-path line is still printed above, but it does not count toward whether the probe reached a service.
        if status != 0 and status not in NO_SERVICE:
            replies += 1
    # When no path got a whole reply the service itself could have sent (every send failed, or every reply was a gateway
    # status), the probe reached nothing: exit non-zero so the call fails as a tool exit and the failure cap governs
    # retries, rather than finishing clean and reading as a fingerprinted origin whose hypothesis was refuted. A run with
    # no paths at all (none is sent today) is not a reached-nothing case.
    return EXIT_NO_REPLY if a.groups and replies == 0 else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
