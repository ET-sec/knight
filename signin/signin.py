#!/usr/local/bin/python
"""Knight's sign-in tool, run inside the hardened sign-in image.

It was the replay tool's sign-in mode until it got an image of its own:
the client that carries a credential may trust the pinned bundle alone
(scripts/check_repo.py check_tool_trust), so it shares no image with the
replay client, which trusts each call's own authority through the egress
proxy. Its behaviour is the mode's, unchanged: its first argument is still
--signin, and its User-Agent is still the replay tool's.

With --signin as its first argument the tool signs in as one
test account of the practice lab that the signed scope lists, and checks the
session it gets. It takes thirteen flags, each once: --address, --host-header,
--target, --scheme, --port, and the account's typed sign-in step, which only
the harness fills from the signed scope: --kind (json or form), --path,
--username-field, --password-field (each the name of a field, never a
value), --session-kind (cookie or bearer), --session-name, --check-path and
--session-send (header, or cookie:<name> for a cookie name of the same
pattern as the fields).
The Host header is the approved target as the gate spells it (lower case, one
trailing dot removed, an address written canonically) or --address, with
:port only when it is --port; the paths and names follow the scope
schema's patterns. A --proxy is refused before any connection: the tool dials
the approved address alone. --scheme is http or https, as the signed scope's
sign-in step writes it. Over https it checks the target's certificate against
BUNDLE alone, for the Host header's host, and writes nothing of a request
until that check passes; a failed handshake or check ends the run tls_failed.
No flag, input or setting turns the check off or names another trust list.

It reads exactly one frame from standard input, a 4-byte big-endian length
and then at most 4096 bytes of <user name>:<password>, split at the first
colon, every byte printable ASCII with no space. It sends one POST of --path
to --address and --port, with exactly these headers in this order:

    Host: <--host-header>
    User-Agent: knight-replay (authorized security test)
    Accept: */*
    Content-Type: application/json or application/x-www-form-urlencoded
    Content-Length: <the body's length>
    Connection: close

and a body of {"<username field>":"<user name>","<password field>":"<password>"}
for json, or the two fields percent-encoded as a form. It follows no
redirect. The session is the value of the one Set-Cookie of the cookie
--session-name names, for cookie, or for bearer the string field of a JSON
object reply that --session-name names: a top-level field, or a path of at
most four object keys joined by dots, such as authentication.token. With a
session it sends one GET of --check-path to the same address and port, with
the Host, User-Agent and Accept headers above, then one session header, then
Connection: close. With --session-send header that header is
`Cookie: <--session-name>=<session>` for cookie and
`Authorization: Bearer <session>` for bearer. With --session-send
cookie:<name> it is `Cookie: <name>=<session>` whatever the session's kind,
with no Authorization header, and the session must then also be a cookie
value (Request for Comments (RFC) 6265 cookie-octets), or the run ends
bad_session before the check is sent. Each send is cut at 20 seconds and
reads at most 1 MiB of its reply.

It prints exactly one JSON line, signin_status, check_status, session_sha256,
check_body_sha256, check_body_bytes, error and nonce, in that order: the first
six each a whole number, a SHA-256 in hexadecimal, a word of SIGNIN_ERRORS or
null, and nonce, always last and never null, 64 lower-case hexadecimal
characters from 32 bytes of the operating system's randomness, made once at
the start of the run before the arguments are read, so every line carries it,
bad_argument and fault included. The line is the call's evidence, whose
SHA-256 the audit chain keeps, and the nonce makes that hash one no guess at
the session can rebuild. Nothing else goes on standard
output or standard error. No header value, no body, no user name, no password
and no session is printed on any path. Every buffer that held the frame, the
password or the session is zeroed once used, on every path. The harness
parses the line (src/knight/parse.py, signin_v1).

With --swap as its first argument the tool tests whether one test
account can read an object another owns. It takes the sign-in flags but
--check-path, then --request-method (GET or HEAD) and --request-path (origin
form, at most 1,024 characters, as the replay tool's path), and --marker at
most once (8 to 64 characters of letters, digits, _ and -, a fixed word that
is no secret). It reads two frames from standard input, the owner's and then
the actor's, and no byte after them, and signs in as each by the step above,
the owner first. Then three times, a second apart, it sends the request as the
owner, as the actor and with no session: the Host, User-Agent and Accept
headers above, the session header the step's --session-send gives (none for
the read with no session), then Connection: close, and no body. It follows no
redirect. It prints one JSON line, owner_signin_status, actor_signin_status,
rounds, error and nonce: rounds a list of each round finished, each holding
owner, actor and none, each of those status, body_sha256, body_bytes and
marker_seen (whether the body holds the marker, null with no --marker). The
same rules hold: no header value, body, user name, password or session is
printed, and every buffer that held a frame, a session or a reply is zeroed.

Standard library only, so nothing is installed in the image.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
import time
from typing import Any

# Copies of the replay tool's rules (replay/replay.py), held to them by tests/test_signin.py: the tool imports nothing
# of Knight's, so the two images each keep their own.
USER_AGENT = "knight-replay (authorized security test)"
DEADLINE_SECONDS = 20  # one send, however slowly the target answers; the sign-in profile gives the container 60
SOCKET_SECONDS = 10  # one socket operation
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::([1-9][0-9]{0,4}))?")
# The trust list an https sign-in checks the target's certificate against, and the only one: Mozilla's bundle,
# config/authorization/cacert.pem byte for byte, which the image copies here and checks at build (signin/Dockerfile,
# scripts/check_repo.py check_tool_trust). On the lab network alone the harness mounts the lab's bundle in its place
# (run._lab_bundle). No flag, input or setting names another.
BUNDLE = "/opt/knight/cacert.pem"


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


# --- sign-in mode (--signin) ------------------------------------------------------------------------------------------
# The sign-in step of a test account the signed scope lists: one POST that signs in, one GET of the check path with
# the session it gave, and one JSON line of statuses, hashes, a length, a fixed word and the run's random nonce. The
# module docstring says what goes on the wire; nothing in this part prints, logs or raises a header value, a body or a
# secret.

SIGNIN_KEYS = ("signin_status", "check_status", "session_sha256", "check_body_sha256", "check_body_bytes", "error",
               "nonce")
# nonce is last: 32 random bytes in lower-case hexadecimal, new each run (the module docstring says why).
NONCE_BYTES = 32
# The error words, and nothing else ever goes in `error`. The first three refuse the run before any connection, the
# rest come from the network, and fault is a failure of the tool itself. The exit code is 0 for every word, since the
# harness reads the word from the line (signin below says when the exit is not 0).
#   bad_argument     an argument is missing, given twice, unknown or out of form
#   proxy_refused    a --proxy: the sign-in dials the approved address alone
#   bad_frame        the standard input frame is not one <user name>:<password> frame
#   refused          a connection could not be made
#   tls_failed       https: the handshake failed, or the certificate did not check against BUNDLE for the Host
#                    header's name; nothing of the request was written
#   timeout          a send ran past its deadline
#   bad_reply        a reply is not one HTTP/1.x reply this tool reads
#   reply_too_large  a reply ran past MAX_REPLY
#   redirect         the sign-in or the check was answered with a redirect, which is never followed
#   check_refused    the check was answered with a status outside 2xx, so the session is not shown to work
#   no_session       the sign-in reply carries no session by the account's rule
#   second_cookie    the sign-in reply sets the named cookie more than once
#   bad_session      the session is out of form, or the JSON reply names the field twice
#   fault            the tool failed
SIGNIN_ERRORS = ("bad_argument", "proxy_refused", "bad_frame", "refused", "tls_failed", "timeout", "bad_reply",
                 "reply_too_large", "redirect", "check_refused", "no_session", "second_cookie", "bad_session", "fault")
SIGNIN_FLAGS = ("--address", "--host-header", "--target", "--scheme", "--port", "--kind", "--path", "--username-field",
                "--password-field", "--session-kind", "--session-name", "--check-path", "--session-send")
FRAME_HEADER = 4  # the frame's big-endian length, decision 0043 item 11
MAX_FRAME = 4096  # the most bytes of <user name>:<password> one frame may hold
MAX_REPLY = 1024 * 1024  # the most bytes of one reply, head and body, the tool reads
MAX_SESSION = 4096  # the longest session it takes
MAX_SESSION_DEPTH = 4  # the most object keys a bearer session's dotted name may step through
MAX_SIGNIN_PATH = 256
# The scope schema's own patterns (schemas/scope.schema.json, accounts[].signin): a path of plain segments with no
# query, and a field, cookie or JSON key name of 1 to 64 safe characters.
SIGNIN_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
FIELD = re.compile(r"[A-Za-z0-9_.-]{1,64}")
PORT = re.compile(r"[1-9][0-9]{0,4}")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-9][0-9][0-9])(?: [^\r\n]*)?")
TOKEN_CHARS = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")  # an HTTP header name (RFC 9110 token)
LENGTH = re.compile(rb"[0-9]{1,10}")
CHUNK = re.compile(rb"([0-9A-Fa-f]{1,8})(?:;[^\r\n]*)?\r\n")
# A cookie's value (RFC 6265 cookie-octet) and a bearer token (RFC 6750 b64token).
COOKIE_VALUE = re.compile(rb"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
BEARER_VALUE = re.compile(rb"[A-Za-z0-9._~+/-]+=*")
UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
HEX = b"0123456789ABCDEF"
SPACE = b" \t\r\n"


class Stop(Exception):
    """The run ends with one word of SIGNIN_ERRORS. It carries the word alone."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def _joined(parts: list[bytes | bytearray | memoryview]) -> bytearray:
    """`parts` copied into one buffer made at their total size, so a secret among them is copied once, into memory the
    caller zeroes."""
    out = bytearray(sum(len(part) for part in parts))
    at = 0
    for part in parts:
        out[at:at + len(part)] = part
        at += len(part)
    return out


def signin_arguments(argv: list[str], mode: str = "--signin", flags: tuple[str, ...] = SIGNIN_FLAGS,
                     optional: tuple[str, ...] = ()) -> dict[str, str]:
    """`mode`, then each of `flags` given once with a value, and each of `optional` at most once, checked: --signin and
    the thirteen flags, or the swap mode's (swap_arguments). Raises Stop: proxy_refused for any --proxy, then
    bad_argument for anything else out of form, a first argument that is not `mode` too. The name an https
    certificate is checked for is the Host header's host (server_name), never a value of its own."""
    if any(word == "--proxy" or word.startswith("--proxy=") for word in argv):
        raise Stop("proxy_refused")
    if argv[:1] != [mode]:
        raise Stop("bad_argument")
    argv = argv[1:]
    if len(argv) % 2:
        raise Stop("bad_argument")
    given: dict[str, str] = {}
    for flag, value in zip(argv[::2], argv[1::2], strict=True):
        if (flag not in flags and flag not in optional) or flag in given:
            raise Stop("bad_argument")
        given[flag] = value
    if set(given) - set(optional) != set(flags):
        raise Stop("bad_argument")
    a = {flag[2:].replace("-", "_"): value for flag, value in given.items()}
    if a["scheme"] not in ("http", "https") or a["kind"] not in ("json", "form") or a["session_kind"] not in ("cookie", "bearer"):
        raise Stop("bad_argument")
    if not PORT.fullmatch(a["port"]) or int(a["port"]) > 65535:
        raise Stop("bad_argument")
    for key in ("path", "check_path"):
        if key in a and (len(a[key]) > MAX_SIGNIN_PATH or not SIGNIN_PATH.fullmatch(a[key])):
            raise Stop("bad_argument")
    if not all(FIELD.fullmatch(a[key]) for key in ("username_field", "password_field", "session_name")):
        raise Stop("bad_argument")
    # --session-send is header, or cookie:<name> with a name of the same pattern, the scope schema's cookie_name.
    send, _, cookie = a["session_send"].partition(":")
    if not (a["session_send"] == "header" or (send == "cookie" and FIELD.fullmatch(cookie))):
        raise Stop("bad_argument")
    try:
        if str(ipaddress.ip_address(a["address"])) != a["address"]:
            raise Stop("bad_argument")
    except ValueError:
        raise Stop("bad_argument") from None
    # The Host header is held to the request mode's rule: a canonical name or address that is the approved target or
    # the approved address, with :port only when it is --port.
    m = HOST_HEADER.fullmatch(a["host_header"])
    if m is None or (m.group(2) is not None and int(m.group(2)) != int(a["port"])):
        raise Stop("bad_argument")
    host = m.group(1)
    if host.startswith("["):
        try:
            if f"[{ipaddress.IPv6Address(host[1:-1])}]" != host:
                raise Stop("bad_argument")
        except ValueError:
            raise Stop("bad_argument") from None
    else:
        try:
            if str(ipaddress.IPv4Address(host)) != host:
                raise Stop("bad_argument")
        except ValueError:
            if not NAME.fullmatch(host):
                raise Stop("bad_argument") from None
    if (host[1:-1] if host.startswith("[") else host) not in (gate_spelling(a["target"]), a["address"]):
        raise Stop("bad_argument")
    a["server_name"] = host[1:-1] if host.startswith("[") else host
    return a


def read_frame(stream: Any, last: bool = True) -> bytearray:
    """The next frame of `stream`, <user name>:<password>, in a buffer the caller zeroes. Raises Stop("bad_frame") for
    a short header, a length of 0 or past MAX_FRAME (refused before any byte of it is read), fewer bytes than the
    length, any byte after them when it is the `last` frame, a byte outside printable ASCII with no space, or no `:`
    with a byte on each side. Every byte read past the header is zeroed before the refusal. The swap mode reads the
    owner's frame with `last` False, then the actor's, the last."""
    header = bytearray(FRAME_HEADER)
    if _fill(stream, header) != FRAME_HEADER:
        raise Stop("bad_frame")
    length = int.from_bytes(header, "big")
    if not 0 < length <= MAX_FRAME:
        raise Stop("bad_frame")
    data, after = bytearray(length), bytearray(1)
    try:
        if _fill(stream, data) != length or (last and _fill(stream, after)):
            raise Stop("bad_frame")
        if any(not 0x21 <= byte <= 0x7E for byte in data) or not 0 < data.find(b":") < length - 1:
            raise Stop("bad_frame")
    except BaseException:
        zero(data)
        raise
    finally:
        zero(after)
    return data


def _fill(stream: Any, buffer: bytearray) -> int:
    """Read into all of `buffer` from the binary `stream`, stopping early only at its end; the count read."""
    got = 0
    with memoryview(buffer) as view:
        while got < len(buffer):
            count = stream.readinto(view[got:])
            if not count:
                break
            got += count
    return got


def _json_escaped(view: memoryview) -> bytearray:
    """`view` as the inside of a JSON string: printable ASCII, so only the quote and the backslash take a backslash."""
    out = bytearray(len(view) + sum(1 for byte in view if byte in b'"\\'))
    at = 0
    for byte in view:
        if byte in b'"\\':
            out[at] = 0x5C
            at += 1
        out[at] = byte
        at += 1
    return out


def _form_escaped(view: memoryview) -> bytearray:
    """`view` percent-encoded for a form body: every byte but the unreserved ones, as urllib's quote with safe=''."""
    out = bytearray(len(view) + 2 * sum(1 for byte in view if byte not in UNRESERVED))
    at = 0
    for byte in view:
        if byte in UNRESERVED:
            out[at] = byte
            at += 1
        else:
            out[at], out[at + 1], out[at + 2] = 0x25, HEX[byte >> 4], HEX[byte & 15]
            at += 3
    return out


def signin_body(a: dict[str, str], frame: bytearray) -> bytearray:
    """The POST body from the frame, in a buffer the caller zeroes: a compact JSON object of the two fields for json,
    a form of them for form. The escaped user name and password are zeroed once copied in."""
    cut = frame.find(b":")
    user, field_user, field_pass = memoryview(frame)[:cut], a["username_field"].encode(), a["password_field"].encode()
    password = memoryview(frame)[cut + 1:]
    escape = _json_escaped if a["kind"] == "json" else _form_escaped
    u, p = escape(user), escape(password)
    try:
        if a["kind"] == "json":
            return _joined([b'{"', field_user, b'":"', u, b'","', field_pass, b'":"', p, b'"}'])
        return _joined([field_user, b"=", u, b"&", field_pass, b"=", p])
    finally:
        user.release()
        password.release()
        zero(u)
        zero(p)


class Reply:
    """One reply read into a buffer of MAX_REPLY + 1 bytes: its status, its headers as (lower-case name, start, end)
    spans of the buffer, and its body as spans. The caller zeroes `buffer`."""

    def __init__(self) -> None:
        self.buffer = bytearray(MAX_REPLY + 1)
        self.size = 0
        self.status: int | None = None
        self.headers: list[tuple[bytes, int, int]] = []
        self.body: list[tuple[int, int]] = []

    def values(self, name: bytes) -> list[tuple[int, int]]:
        return [(start, end) for key, start, end in self.headers if key == name]


def _head(reply: Reply, end: int) -> None:
    """Read the status line and the header lines of buffer[:end]. Raises Stop("bad_reply") for a line out of form."""
    buf = reply.buffer
    with memoryview(buf) as view:
        line_end = buf.find(b"\r\n", 0, end + 2)
        status = STATUS_LINE.fullmatch(view[:line_end])
        if status is None:
            raise Stop("bad_reply")
        reply.status = int(status.group(1))
        at = line_end + 2
        while at < end + 2:
            stop = buf.find(b"\r\n", at, end + 2)
            if buf[at] in b" \t":  # a folded line, which RFC 9112 refuses
                raise Stop("bad_reply")
            colon = buf.find(b":", at, stop)
            if colon <= at or TOKEN_CHARS.fullmatch(view[at:colon]) is None:
                raise Stop("bad_reply")
            start, last = colon + 1, stop
            while start < last and buf[start] in b" \t":
                start += 1
            while last > start and buf[last - 1] in b" \t":
                last -= 1
            reply.headers.append((bytes(view[at:colon]).lower(), start, last))
            at = stop + 2


def _chunks(buf: bytearray, at: int, end: int) -> list[tuple[int, int]] | None:
    """The data spans of a chunked body in buf[at:end], or None while it is not whole. Raises Stop("bad_reply")."""
    spans = []
    with memoryview(buf) as view:
        while True:
            m = CHUNK.match(view[:end], at)
            if m is None:
                # A size line still arriving, or one out of form.
                if buf.find(b"\r\n", at, end) < 0 and end - at < 1024:
                    return None
                raise Stop("bad_reply")
            size, at = int(m.group(1), 16), m.end()
            if size == 0:
                break
            if at + size + 2 > end:
                return None
            if view[at + size:at + size + 2] != b"\r\n":
                raise Stop("bad_reply")
            spans.append((at, at + size))
            at += size + 2
        # The trailer lines, then the empty line that ends the body.
        while True:
            stop = buf.find(b"\r\n", at, end)
            if stop < 0:
                return None
            if stop == at:
                return spans
            at = stop + 2


def receive(sock: socket.socket, deadline: float, reply: Reply, head: bool = False) -> None:
    """Read one reply from `sock` into `reply` by its framing: Content-Length, chunked, or to the close. Raises Stop:
    timeout past the deadline, reply_too_large past MAX_REPLY, bad_reply for a reply out of form. The status is kept
    in `reply` as soon as the head is read, whatever comes after. With `head` the reply answers a HEAD, so it ends at
    its head whatever length it names (RFC 9110 section 9.3.2)."""
    buf = reply.buffer
    head_end, need, chunked = -1, None, False
    with memoryview(buf) as view:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Stop("timeout")
            sock.settimeout(min(SOCKET_SECONDS, left))
            count = sock.recv_into(view[reply.size:])
            reply.size += count
            if reply.size > MAX_REPLY:
                raise Stop("reply_too_large")
            if head_end < 0:
                head_end = buf.find(b"\r\n\r\n", 0, reply.size)
                if head_end >= 0:
                    _head(reply, head_end)
                    if 100 <= reply.status < 200:
                        raise Stop("bad_reply")
                    lengths = {bytes(view[s:e]) for s, e in reply.values(b"content-length")}
                    codings = reply.values(b"transfer-encoding")
                    if codings and (lengths or len(codings) > 1 or bytes(view[codings[0][0]:codings[0][1]]).lower() != b"chunked"):
                        raise Stop("bad_reply")
                    if len(lengths) > 1 or any(LENGTH.fullmatch(v) is None for v in lengths):
                        raise Stop("bad_reply")
                    chunked = bool(codings)
                    if reply.status in (204, 304) or head:
                        need = head_end + 4
                    elif lengths:
                        need = head_end + 4 + int(lengths.pop())
                        if need > MAX_REPLY:
                            raise Stop("reply_too_large")
            if head_end >= 0:
                start = head_end + 4
                if need is not None and reply.size >= need:
                    reply.body = [(start, need)] if need > start else []
                    return
                if chunked and buf.endswith(b"\r\n\r\n", 0, reply.size):
                    spans = _chunks(buf, start, reply.size)
                    if spans is not None:
                        reply.body = spans
                        return
            if count == 0:
                if head_end < 0 or need is not None or chunked:
                    raise Stop("bad_reply")
                reply.body = [(head_end + 4, reply.size)] if reply.size > head_end + 4 else []
                return


def tls_context() -> ssl.SSLContext:
    """The context of an https sign-in: BUNDLE alone as its trust list, never the machine's store or a setting, TLS 1.2
    or later, since the target chooses, and the certificate and the name checked, as PROTOCOL_TLS_CLIENT sets them and
    nothing here unsets. An unreadable BUNDLE raises, and the run ends in fault."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    return context


def exchange(a: dict[str, str], request: bytearray, reply: Reply, head: bool = False) -> None:
    """Send `request` to --address and --port alone and read the one reply, within DEADLINE_SECONDS. Over https the
    connection is wrapped first, its certificate checked against BUNDLE for server_name, and nothing is written until
    that passes. Raises Stop: refused when no connection is made, tls_failed when the handshake or the check fails,
    timeout, and receive's words; any other socket failure is bad_reply."""
    deadline = time.monotonic() + DEADLINE_SECONDS
    context = tls_context() if a["scheme"] == "https" else None
    try:
        sock = socket.create_connection((a["address"], int(a["port"])), min(SOCKET_SECONDS, DEADLINE_SECONDS))
    except TimeoutError:
        raise Stop("timeout") from None
    except OSError:
        raise Stop("refused") from None
    try:
        sock.settimeout(max(0.01, min(SOCKET_SECONDS, deadline - time.monotonic())))
        if context is not None:
            try:
                sock = context.wrap_socket(sock, server_hostname=a["server_name"])
            except TimeoutError:
                raise
            except OSError:
                raise Stop("tls_failed") from None
        sock.sendall(request)
        receive(sock, deadline, reply, head)
    except TimeoutError:
        raise Stop("timeout") from None
    except OSError:
        raise Stop("bad_reply") from None
    finally:
        sock.close()


def request_head(a: dict[str, str], method: str, path: str) -> bytes:
    """The request line and the fixed headers before the per-request ones, which hold no secret."""
    return (f"{method} {path} HTTP/1.1\r\nHost: {a['host_header']}\r\nUser-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\n").encode("ascii")


def take_session(a: dict[str, str], reply: Reply) -> bytearray:
    """The session in the sign-in reply by the account's rule, in a buffer the caller zeroes. Raises Stop: redirect
    for a 3xx, no_session for any other status outside 2xx or no session, second_cookie, bad_session."""
    if 300 <= reply.status < 400:
        raise Stop("redirect")
    if not 200 <= reply.status < 300:
        raise Stop("no_session")
    span = _cookie(a, reply) if a["session_kind"] == "cookie" else _bearer(a, reply)
    start, end = span
    if end - start > MAX_SESSION:
        raise Stop("bad_session")
    with memoryview(reply.buffer) as view:
        pattern = COOKIE_VALUE if a["session_kind"] == "cookie" else BEARER_VALUE
        if pattern.fullmatch(view[start:end]) is None:
            raise Stop("bad_session")
        session = bytearray(end - start)
        session[:] = view[start:end]
    return session


def _cookie(a: dict[str, str], reply: Reply) -> tuple[int, int]:
    """The span of the value of the one Set-Cookie of the named cookie, its quotes taken off."""
    buf, name, found = reply.buffer, a["session_name"].encode(), []
    with memoryview(buf) as view:
        for start, end in reply.values(b"set-cookie"):
            equals = buf.find(b"=", start, end)
            if equals < 0:
                continue
            first, last = start, equals
            while last > first and buf[last - 1] in b" \t":
                last -= 1
            if view[first:last] != name:
                continue
            stop = buf.find(b";", equals + 1, end)
            stop = end if stop < 0 else stop
            first, last = equals + 1, stop
            while first < last and buf[first] in b" \t":
                first += 1
            while last > first and buf[last - 1] in b" \t":
                last -= 1
            if last - first >= 2 and buf[first] == 0x22 and buf[last - 1] == 0x22:
                first, last = first + 1, last - 1
            found.append((first, last))
    if len(found) > 1:
        raise Stop("second_cookie")
    if not found or found[0][0] == found[0][1]:
        raise Stop("no_session")
    return found[0]


def _string_end(buf: bytearray, at: int, end: int) -> int:
    """The index just past the JSON string that opens at buf[at], or -1 when it does not close before `end`."""
    at += 1
    while at < end:
        byte = buf[at]
        if byte == 0x5C:
            at += 2
            continue
        if byte == 0x22:
            return at + 1
        at += 1
    return -1


def _skip_space(buf: bytearray, at: int, end: int) -> int:
    while at < end and buf[at] in SPACE:
        at += 1
    return at


def _value_end(buf: bytearray, at: int, end: int) -> int:
    """The index just past the JSON value at buf[at], read for its extent alone, or -1 when it does not end."""
    if at >= end:
        return -1
    if buf[at] == 0x22:
        return _string_end(buf, at, end)
    if buf[at] in b"{[":
        depth = 0
        while at < end:
            byte = buf[at]
            if byte == 0x22:
                at = _string_end(buf, at, end)
                if at < 0:
                    return -1
                continue
            if byte in b"{[":
                depth += 1
            elif byte in b"}]":
                depth -= 1
                if depth == 0:
                    return at + 1
            at += 1
        return -1
    start = at
    while at < end and buf[at] not in b",}] \t\r\n":
        at += 1
    return at if at > start else -1


def _member(buf: bytearray, at: int, end: int, name: bytes, last: bool) -> tuple[int, int] | None:
    """The span of the value of key `name` in the JSON object buf[at:end] holds, with space around it, read for its
    extent alone, or None when the object has no such key. Raises Stop: no_session for anything but one object,
    bad_session for the key given twice, or, when `last`, given as anything but a string with no escape. A key is
    decoded only when it holds an escape, and no value is ever decoded."""
    found = None
    at = _skip_space(buf, at, end)
    if at >= end or buf[at] != 0x7B:
        raise Stop("no_session")
    at = _skip_space(buf, at + 1, end)
    if at < end and buf[at] == 0x7D:
        at += 1
    else:
        while True:
            if at >= end or buf[at] != 0x22:
                raise Stop("no_session")
            key_end = _string_end(buf, at, end)
            if key_end < 0:
                raise Stop("no_session")
            key = bytes(buf[at + 1:key_end - 1])
            if b"\\" in key:
                try:
                    key = json.loads(b'"' + key + b'"').encode("utf-8", "surrogatepass")
                except ValueError:
                    raise Stop("no_session") from None
            at = _skip_space(buf, key_end, end)
            if at >= end or buf[at] != 0x3A:
                raise Stop("no_session")
            at = _skip_space(buf, at + 1, end)
            value_end = _value_end(buf, at, end)
            if value_end < 0:
                raise Stop("no_session")
            if key == name:
                if found is not None or (last and (buf[at] != 0x22 or buf.find(b"\\", at, value_end) >= 0)):
                    raise Stop("bad_session")
                found = (at, value_end)
            at = _skip_space(buf, value_end, end)
            if at < end and buf[at] == 0x2C:
                at = _skip_space(buf, at + 1, end)
                continue
            if at < end and buf[at] == 0x7D:
                at += 1
                break
            raise Stop("no_session")
    if _skip_space(buf, at, end) != end:
        raise Stop("no_session")
    return found


def _bearer(a: dict[str, str], reply: Reply) -> tuple[int, int]:
    """The span of the string field the session name gives in the JSON object the body holds. The name is a path of
    one to MAX_SESSION_DEPTH object keys joined by dots, the lab shop's being authentication.token: each key but the
    last names an object, read in turn, and the last a string. A body that is not one object, a step through anything
    but an object, a key the reply does not hold, an empty field, an empty step or a longer path is no_session; a key
    on the path given twice, or a last value that is anything but a string with no escape, is bad_session."""
    if len(reply.body) != 1:
        raise Stop("no_session")
    path = a["session_name"].encode().split(b".")
    if len(path) > MAX_SESSION_DEPTH or b"" in path:
        raise Stop("no_session")
    buf, (at, end) = reply.buffer, reply.body[0]
    for step, name in enumerate(path):
        span = _member(buf, at, end, name, step == len(path) - 1)
        if span is None:
            raise Stop("no_session")
        at, end = span
    if end - at == 2:
        raise Stop("no_session")
    return at + 1, end - 1


def signed_session(a: dict[str, str], frame: bytearray, held: list[bytearray], out: dict[str, Any], key: str) -> bytearray:
    """Sign in with `frame` by the account's step: one POST of --path, its status put in out[key] whatever follows,
    and the session the reply gives, in a buffer the caller zeroes. Every buffer made here is put in `held` for the
    caller to zero on every path, and the frame, the body, the request and the reply are zeroed once used."""
    body = signin_body(a, frame)
    held.append(body)
    zero(frame)
    kind = b"application/json" if a["kind"] == "json" else b"application/x-www-form-urlencoded"
    post = _joined([request_head(a, "POST", a["path"]), b"Content-Type: ", kind, b"\r\nContent-Length: ",
                    str(len(body)).encode("ascii"), b"\r\nConnection: close\r\n\r\n", body])
    held.append(post)
    zero(body)
    first = Reply()
    held.append(first.buffer)
    try:
        exchange(a, post, first)
    finally:
        zero(post)
        out[key] = first.status
    session = take_session(a, first)
    held.append(session)
    zero(first.buffer)
    return session


def session_header(a: dict[str, str], session: bytearray) -> bytes:
    """The start of the header that carries `session`, up to the session itself: `Cookie: <name>=` for a cookie,
    `Authorization: Bearer ` for a bearer, and `Cookie: <cookie_name>=` with --session-send cookie:<name>."""
    if a["session_send"] == "header":
        return (b"Cookie: " + a["session_name"].encode() + b"=") if a["session_kind"] == "cookie" else b"Authorization: Bearer "
    # Sent as the named cookie whatever its kind, so the session must be a cookie value too, matched here before the
    # request is built; a bearer session has passed BEARER_VALUE in take_session as well. This match is defence in
    # depth: every byte BEARER_VALUE takes is a cookie octet, and a cookie session has
    # passed COOKIE_VALUE in take_session already, so no session that reaches here fails it today. It stays so that a
    # later change to either pattern cannot put a byte that ends or splits the Cookie header on the wire, and it has
    # no test, as no session can reach it.
    if COOKIE_VALUE.fullmatch(session) is None:
        raise Stop("bad_session")
    return b"Cookie: " + a["session_send"].partition(":")[2].encode() + b"="


def signin(argv: list[str]) -> int:
    """The sign-in mode: print one line of SIGNIN_KEYS and return 0, whatever its word.

    The exit is not 0 only on a path that prints no line: the operating system gives no randomness for the nonce, the
    write or the flush of the line fails, as on a closed standard output, or an interrupt (KeyboardInterrupt, which is
    no Exception) ends the run before the write. Each propagates, and Python exits non-zero; a signal that kills the
    process prints no line either. Every other path ends in the one line and exit 0, so the harness classes the run by
    the line's word alone. The nonce is made first, before the arguments are read, and every line carries it."""
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {**dict.fromkeys(SIGNIN_KEYS), "nonce": nonce}
    held: list[bytearray] = []
    try:
        a = signin_arguments(argv)
        frame = read_frame(sys.stdin.buffer.raw)
        held.append(frame)
        session = signed_session(a, frame, held, out, "signin_status")
        out["session_sha256"] = hashlib.sha256(session).hexdigest()
        carry = session_header(a, session)
        get = _joined([request_head(a, "GET", a["check_path"]), carry, session, b"\r\nConnection: close\r\n\r\n"])
        held.append(get)
        zero(session)
        second = Reply()
        held.append(second.buffer)
        try:
            exchange(a, get, second)
        finally:
            zero(get)
            out["check_status"] = second.status
        digest, size = hashlib.sha256(), 0
        with memoryview(second.buffer) as view:
            for start, end in second.body:
                digest.update(view[start:end])
                size += end - start
        out["check_body_sha256"], out["check_body_bytes"] = digest.hexdigest(), size
        if 300 <= second.status < 400:
            out["error"] = "redirect"
        elif not 200 <= second.status < 300:
            out["error"] = "check_refused"
    except Stop as stop:
        out["error"] = stop.word
    except Exception:
        # Any failure of the tool itself is the one word, so no text of it reaches an output.
        out = {**dict.fromkeys(SIGNIN_KEYS), "error": "fault", "nonce": nonce}
    finally:
        for buffer in held:
            zero(buffer)
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


# --- swap mode (--swap) -----------------------------------------------------------------------------------------------
# Sign in as two test accounts of one sign-in step, the owner's frame first and the actor's second, then
# read one object ROUNDS times in turn as the owner, as the actor and with no session, GAP_SECONDS apart, and print one
# JSON line: each sign-in's status, each read's status, body hash and length and whether the body holds the call's
# marker, an error word and the nonce. The module docstring's rules for the sign-in hold here too; nothing in this
# part prints, logs or raises a header value, a body or a secret.

SWAP_KEYS = ("owner_signin_status", "actor_signin_status", "rounds", "error", "nonce")
SEND_KEYS = ("status", "body_sha256", "body_bytes", "marker_seen")
SWAP_WHO = ("owner", "actor", "none")
# The sign-in step's flags but the check path, then the object's method and path; --marker may be left out.
SWAP_FLAGS = (*(flag for flag in SIGNIN_FLAGS if flag != "--check-path"), "--request-method", "--request-path")
SWAP_OPTIONAL = ("--marker",)
SWAP_METHODS = ("GET", "HEAD")  # a read alone: the same request goes out nine times
ROUNDS = 3
GAP_SECONDS = 1
REQUEST_PATH_MAX = 1024
# Origin form: one leading slash and no second, every character printable ASCII but the backslash and #, so the path
# can never name another host. The same rule as the replay tool's origin form, held to it by tests/test_signin.py.
REQUEST_PATH = re.compile(r"/(?!/)[\x21\x22\x24-\x5b\x5d-\x7e]*")
# A marker is a fixed word from the lab's answer key or the operator, never a secret: no dot, slash or colon, so it
# can never read as an address, a host name or a path.
MARKER = re.compile(r"[A-Za-z0-9_-]{8,64}")


def swap_arguments(argv: list[str]) -> dict[str, str]:
    """--swap, the sign-in step's flags but --check-path, --request-method and --request-path, each once, and
    --marker at most once, checked as signin_arguments checks them. Raises Stop as signin_arguments does."""
    a = signin_arguments(argv, "--swap", SWAP_FLAGS, SWAP_OPTIONAL)
    if a["request_method"] not in SWAP_METHODS:
        raise Stop("bad_argument")
    if len(a["request_path"]) > REQUEST_PATH_MAX or REQUEST_PATH.fullmatch(a["request_path"]) is None:
        raise Stop("bad_argument")
    if "marker" in a and MARKER.fullmatch(a["marker"]) is None:
        raise Stop("bad_argument")
    return a


def swap_read(a: dict[str, str], session: bytearray | None, held: list[bytearray]) -> dict[str, Any]:
    """One read of the object, with `session` or with none: its status, body hash and length, and whether the body
    holds the marker (None when the call names none). A redirect is kept as its status and never followed."""
    head = request_head(a, a["request_method"], a["request_path"])
    parts: list[bytes | bytearray | memoryview] = [head]
    if session is not None:
        parts += [session_header(a, session), session, b"\r\n"]
    request = _joined([*parts, b"Connection: close\r\n\r\n"])
    held.append(request)
    reply = Reply()
    held.append(reply.buffer)
    try:
        exchange(a, request, reply, a["request_method"] == "HEAD")
    finally:
        zero(request)
    with memoryview(reply.buffer) as view:
        body = _joined([view[start:end] for start, end in reply.body])
    held.append(body)
    zero(reply.buffer)
    seen = body.find(a["marker"].encode("ascii")) >= 0 if "marker" in a else None
    read = {"status": reply.status, "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body),
            "marker_seen": seen}
    zero(body)
    return read


def swap(argv: list[str]) -> int:
    """The swap mode: print one line of SWAP_KEYS and return 0, whatever its word, as signin does. `rounds` holds each
    round finished before a failure, and is null when the run ended before both sign-ins went through."""
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {**dict.fromkeys(SWAP_KEYS), "nonce": nonce}
    held: list[bytearray] = []
    try:
        a = swap_arguments(argv)
        frames = [read_frame(sys.stdin.buffer.raw, last=False)]
        held.append(frames[0])
        frames.append(read_frame(sys.stdin.buffer.raw))
        held.append(frames[1])
        owner = signed_session(a, frames[0], held, out, "owner_signin_status")
        actor = signed_session(a, frames[1], held, out, "actor_signin_status")
        rounds: list[dict[str, Any]] = []
        out["rounds"] = rounds
        for count in range(ROUNDS):
            if count:
                time.sleep(GAP_SECONDS)
            rounds.append(dict(zip(SWAP_WHO, (swap_read(a, owner, held), swap_read(a, actor, held), swap_read(a, None, held)),
                                   strict=True)))
    except Stop as stop:
        out["error"] = stop.word
    except Exception:
        out = {**dict.fromkeys(SWAP_KEYS), "error": "fault", "nonce": nonce}
    finally:
        for buffer in held:
            zero(buffer)
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str]) -> int:
    return swap(argv) if argv[:1] == ["--swap"] else signin(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
