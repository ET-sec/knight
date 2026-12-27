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
colon, every byte printable ASCII, a space among them. It sends one POST of --path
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
Connection: close; and when that is answered 2xx, one more GET of the same
path with no session header, which must not be answered 2xx, or the run ends
check_open. With --session-send header that header is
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
account can read an object another owns. It takes the sign-in flags,
then --request-method (GET or HEAD) and --request-path (origin
form, at most 1,024 characters, as the replay tool's path), and --marker at
most once (8 to 64 characters of letters, digits, _ and -, a fixed word that
is no secret). It reads two frames from standard input, the owner's and then
the actor's, and no byte after them, and signs in as each by the step above,
the owner first. A sign-in's 2xx reply that sets the cookie is no proof (many
applications give every visitor one and answer a wrong password 200), so it
then asks --check-path with GET as the owner, as the actor and with no session.
Unless both sessions get a 2xx the run ends check_refused, before any read of
the object. The same three are asked again after the last read, and that
check only records what it got, a null for a request with no whole reply: the
reads are done, and what the actor read needs no proof that it signed in. A
path that answers a request with no session too shows nothing of either
session, and is recorded the same way; the judge then takes no refusal of the
actor for a control that works.
Then three times, a second apart, it sends the request as the
owner, as the actor and with no session: the Host, User-Agent and Accept
headers above, the session header the step's --session-send gives (none for
the read with no session), then Connection: close, and no body. It follows no
redirect. It prints one JSON line, owner_signin_status, actor_signin_status,
checks, rounds, error and nonce: checks a list of each check finished, each
holding the status owner, actor and none got; rounds a list of each round finished, each holding
owner, actor and none, each of those status, body_sha256, body_bytes and
marker_seen (whether the body holds the marker, null with no --marker). The
same rules hold: no header value, body, user name, password or session is
printed, and every buffer that held a frame, a session or a reply is zeroed.

With --swaplist as its first argument the tool does the swap mode's read for
a list of objects with one pair of sign-ins. It takes the swap mode's flags but
--request-method, --request-path and --marker, and --objects, one compact JSON
word: 1 to 25 objects of {"marker", "object"}, each held to the swap mode's rules, no
object twice, the word spelled exactly as this tool would spell it. It signs in and
checks both sessions as the swap mode does. Then for each object in turn it makes
the swap mode's three rounds of reads with GET, and after them asks the check path
as the owner, as the actor and with no session again, so each object has a check
before it and one after it. A read with no whole reply ends that object alone, and
the next is read. The list ends early in one of three words: session once a check
does not show both accounts signed in, replies once two objects in a row ended in a
word, and time once less than OBJECT_SECONDS of LIST_SECONDS is left. Each object it
did not start is named not_read. It prints one JSON line, owner_signin_status,
actor_signin_status, check (the first check), objects, stopped, error and nonce, with
one entry of objects for each given, in the order given: rounds as the swap mode's,
check (the one after it) and ended, a word or null. A list that finished no object
ends in the first one's word. No path and no marker is printed.

With --seed as its first argument the tool plants a
canary in an object the owner holds and reads whether the actor is served it.
It takes the swap mode's flags but --request-method and --marker, and
--seed-field, one JSON member name (a letter or _, then at most 63 letters,
digits or _). It reads the two frames, signs in and checks both sessions as the
swap mode does, before the write and after the last read. A check path that
answers a request with no session too ends the run check_open before the write,
since nothing would be judged for the change it makes to the owner's object. Then
it makes a canary, 16 bytes of the operating system's randomness written as 32
lower-case hexadecimal characters, and sends one PATCH of --request-path
through the owner's session: the Host, User-Agent and Accept headers above,
the session header, Content-Type: application/json, Content-Length and
Connection: close, and the body {"<seed field>":"<canary>"} and nothing else.
It follows no redirect. Whatever the write's status, it then reads the object
three times, a second apart and a second after the write, as the owner, as the
actor and with no session, with GET alone, as the swap mode reads. It prints
one JSON line, owner_signin_status, actor_signin_status, checks, seed_status (the
write's status), canary_sha256 (the SHA-256 of the canary's 32 characters, so
a value found later can be shown to be this run's), rounds, error and nonce,
each read holding status, body_sha256, body_bytes and canary_seen. The canary
is never printed and is in no error word; every buffer that held it is zeroed
on every path. The one copy the randomness call returns is an immutable bytes
object, which no code can zero: it is copied into a buffer at once and dropped,
and stays in memory until it is freed.

With --upgrade as its first argument the tool tests whether one
WebSocket endpoint opens a socket for a request from another site. It takes the
sign-in flags but --check-path, then --socket-path (the profile's object_path
rule: no "//", no dot segment, no % escape, and the swap's bound), each once,
and refuses before any connection, as not_cookie_session, a step whose session
is not a cookie sent as itself (--session-kind cookie and --session-send
header). It reads one frame and no byte after it, and signs in by the step
above. From the session's Set-Cookie it picks five closed words, samesite,
secure, partitioned, path (whether the cookie's path covers the socket's) and
kept (whether a browser would store the cookie at all: false for a control
byte, a Domain the host does not match, an expired Max-Age or Expires, or a
broken __Secure- or __Host- prefix), and never prints their text. Then three
times, a second apart, it sends four opening handshakes (RFC 6455), each on a
connection of its own: own, signed in with Origin: <--scheme>://<--host-header>
and Sec-Fetch-Site same-origin; foreign_plain, signed in with Origin:
https://knight-foreign.invalid and no Fetch Metadata, as Chrome sends it;
foreign_fetch, signed in with that Origin and Sec-Fetch-Site cross-site, as
Firefox sends it; and none, with no session, that Origin and no Fetch
Metadata. Each is a GET of --socket-path with the Host, User-Agent and Accept
headers above, then Upgrade: websocket, Connection: Upgrade,
Sec-WebSocket-Version: 13, a Sec-WebSocket-Key of 16 fresh random bytes, the
Origin, for own and foreign_fetch the Fetch Metadata (the Sec-Fetch-Site,
Sec-Fetch-Mode websocket, Sec-Fetch-Dest empty; a browser sends them over wss
alone, this tool over http too), the session header for the three signed in,
and no body. It reads each reply to the end of its head, at most 16 KiB, takes
no byte after it, closes the connection and never writes a frame; a reply
status over 599 ends the run as bad_reply, as does a sign-in status over 599,
which is then printed as null on every path, a sign-in reply read whole or
one the reader stopped on after its status line. A
reply that sets the session's name again with words other than the sign-in's,
or twice, makes kept false. A socket that opens may still run the server's own
code for a new socket, which this tool cannot see or stop. It
prints one JSON line, signin_status, samesite, secure, partitioned, path, kept,
rounds, error and nonce: rounds a list of each round finished, each holding
own, foreign_plain, foreign_fetch and none, each of those status, upgrade_ok,
accept_ok, head_sha256, head_bytes and request_sha256 (the request's hash with
the session replaced by a fixed placeholder). The same rules hold: no header value,
attribute, body, user name, password or session is printed, and every buffer
that held the frame, the session, a request or a reply is zeroed.

Before it reads an argument or a byte of standard input, each mode turns off
core dumps and its own dumpable flag (harden), so a crash leaves no dump of
the password, not even for a collector the kernel pipes dumps to. A run that
cannot ends as fault, with nothing read.

Standard library only, so nothing is installed in the image.
"""

from __future__ import annotations

import base64
import ctypes
import datetime
import email.utils
import hashlib
import ipaddress
import json
import re
import resource
import secrets
import socket
import ssl
import sys
import time
from typing import Any

# Copies of the replay tool's rules (containers/replay/replay.py), held to them by tests/test_signin.py: the tool imports nothing
# of Knight's, so the two images each keep their own.
USER_AGENT = "knight-replay (authorized security test)"
DEADLINE_SECONDS = 20  # one send, however slowly the target answers; the sign-in profile gives the container 90
SOCKET_SECONDS = 10  # one socket operation
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::([1-9][0-9]{0,4}))?")
# The trust list an https sign-in checks the target's certificate against, and the only one: Mozilla's bundle,
# config/authorization/cacert.pem byte for byte, which the image copies here and checks at build (containers/signin/Dockerfile,
# scripts/check_repo.py check_tool_trust). On the lab network alone the harness mounts the lab's bundle in its place
# (run._lab_bundle). No flag, input or setting names another.
BUNDLE = "/opt/knight/cacert.pem"

# prctl's PR_SET_DUMPABLE, as the key broker and the egress proxy set it (sandbox/broker/serve.py, sandbox/egress/serve.py).
PR_SET_DUMPABLE = 4


def harden() -> None:
    """No core dump, and no dumpable process: the kernel writes no dump of one, piped to a collector or not. Raises
    when either cannot be set, which ends a mode as fault. The image is Linux; elsewhere, where only Knight's own
    tests run this file, there is no such flag and the core limit alone is set."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform != "linux":
        return
    prctl = getattr(ctypes.CDLL(None, use_errno=True), "prctl", None)
    if prctl is None or prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError("prctl(PR_SET_DUMPABLE) failed")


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
#   bad_reply        a reply is not one HTTP/1.x reply this tool reads, a status past 599 included
#   reply_too_large  a reply ran past MAX_REPLY
#   redirect         the sign-in or the check was answered with a redirect, which is never followed
#   check_refused    the check was answered with a status outside 2xx, so the session is not shown to work
#   check_open       the check path answered 2xx to the same request with no session too, so the check shows nothing
#   login_refused the sign-in was answered 401 or 403: the target refused the user name or the password
#   no_session       the sign-in reply carries no session by the account's rule, and is no 401 or 403
#   second_cookie    the sign-in reply sets the named cookie more than once
#   bad_session      the session is out of form, or the JSON reply names the field twice
#   fault            the tool failed
SIGNIN_ERRORS = ("bad_argument", "proxy_refused", "bad_frame", "refused", "tls_failed", "timeout", "bad_reply",
                 "reply_too_large", "redirect", "check_refused", "check_open", "login_refused", "no_session",
                 "second_cookie", "bad_session", "fault")
SIGNIN_FLAGS = ("--address", "--host-header", "--target", "--scheme", "--port", "--kind", "--path", "--username-field",
                "--password-field", "--session-kind", "--session-name", "--check-path", "--session-send")
FRAME_HEADER = 4  # the frame's big-endian length, decision 0043 item 11
MAX_FRAME = 4096  # the most bytes of <user name>:<password> one frame may hold
MAX_REPLY = 1024 * 1024  # the most bytes of one reply, head and body, the tool reads
MAX_SESSION = 4096  # the longest session it takes
MAX_SESSION_DEPTH = 4  # the most object keys a bearer session's dotted name may step through
MAX_SIGNIN_PATH = 256
# The scope schema's own patterns (config/schemas/scope.schema.json, accounts[].signin): a path of plain segments with no
# query, and a field, cookie or JSON key name of 1 to 64 safe characters.
SIGNIN_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
FIELD = re.compile(r"[A-Za-z0-9_.-]{1,64}")
PORT = re.compile(r"[1-9][0-9]{0,4}")
# A status from 100 to 599, the classes RFC 9110 defines. One past 599 is bad_reply here, so the line always parses: the
# parsers take 100 to 599, and a target's odd status is its reply out of form, not output to distrust.
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9][0-9])(?: [^\r\n]*)?")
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
    the thirteen flags, or the swap mode's (swap_arguments) or the upgrade mode's (upgrade_arguments). Raises Stop:
    proxy_refused for any --proxy, then bad_argument for anything else out of form, a first argument that is not
    `mode` too. The name an https certificate is checked for is the Host header's host (server_name), never a value of
    its own."""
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
    length, any byte after them when it is the `last` frame, a byte outside printable ASCII (0x20 to 0x7E), or no `:`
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
        if any(not 0x20 <= byte <= 0x7E for byte in data) or not 0 < data.find(b":") < length - 1:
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
    """One reply read into a buffer of MAX_REPLY + 1 bytes, or `size` (the upgrade mode reads a head alone into
    UPGRADE_HEAD_MAX): its status, its headers as (lower-case name, start, end) spans of the buffer, and its body as
    spans. The caller zeroes `buffer`."""

    def __init__(self, size: int = MAX_REPLY + 1) -> None:
        self.buffer = bytearray(size)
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


def exchange(a: dict[str, str], request: bytearray, reply: Reply, head: bool = False, read: Any = None) -> None:
    """Send `request` to --address and --port alone and read the one reply, within DEADLINE_SECONDS. Over https the
    connection is wrapped first, its certificate checked against BUNDLE for server_name, and nothing is written until
    that passes. Raises Stop: refused when no connection is made, tls_failed when the handshake or the check fails,
    timeout, and receive's words; any other socket failure is bad_reply. `read`, when given, reads the reply in
    receive's place (the upgrade mode's read_head), and the connection is closed on every path either way."""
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
        if read is None:
            receive(sock, deadline, reply, head)
        else:
            read(sock, deadline, reply)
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


def take_session(a: dict[str, str], reply: Reply, attributes: list[tuple[int, int, int]] | None = None) -> bytearray:
    """The session in the sign-in reply by the account's rule, in a buffer the caller zeroes. Raises Stop: redirect
    for a 3xx, login_refused for a 401 or 403, no_session for any other status outside 2xx or no session, second_cookie, bad_session. With
    `attributes`, a cookie session's Set-Cookie spans go in it (_cookie)."""
    if 300 <= reply.status < 400:
        raise Stop("redirect")
    if reply.status in (401, 403):
        raise Stop("login_refused")
    if not 200 <= reply.status < 300:
        raise Stop("no_session")
    span = _cookie(a, reply, attributes) if a["session_kind"] == "cookie" else _bearer(a, reply)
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


def _cookie(a: dict[str, str], reply: Reply, attributes: list[tuple[int, int, int]] | None = None) -> tuple[int, int]:
    """The span of the value of the one Set-Cookie of the named cookie, its quotes taken off. With `attributes`, that
    Set-Cookie's (start, stop, end) is put in it too, for the upgrade mode's cookie_words: buffer[start:end] is the
    whole header value and buffer[stop:end] its text after the cookie's value, its attributes."""
    found = _named_cookies(a, reply)
    if len(found) > 1:
        raise Stop("second_cookie")
    if not found or found[0][0] == found[0][1]:
        raise Stop("no_session")
    first, last, start, stop, end = found[0]
    if attributes is not None:
        attributes.append((start, stop, end))
    return first, last


def _named_cookies(a: dict[str, str], reply: Reply) -> list[tuple[int, int, int, int, int]]:
    """Each Set-Cookie of --session-name in `reply`, in order, as (first, last, start, stop, end): buffer[first:last]
    the cookie's value, its quotes taken off, and (start, stop, end) as _cookie puts them in its `attributes`. It
    raises nothing, so the upgrade mode reads a handshake reply's Set-Cookie of the name, an empty one too, with it."""
    buf, name = reply.buffer, a["session_name"].encode()
    found: list[tuple[int, int, int, int, int]] = []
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
            found.append((first, last, start, stop, end))
    return found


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


def _one_span(reply: Reply) -> None:
    """The body's chunks moved together inside the reply's own buffer, so a session that arrived in several is read as
    one. Nothing is copied out of the buffer, which the caller zeroes whole."""
    start = at = reply.body[0][0]
    with memoryview(reply.buffer) as view:
        for first, last in reply.body:
            if first != at:
                view[at:at + last - first] = view[first:last]
            at += last - first
    reply.body = [(start, at)]


def _bearer(a: dict[str, str], reply: Reply) -> tuple[int, int]:
    """The span of the string field the session name gives in the JSON object the body holds. The name is a path of
    one to MAX_SESSION_DEPTH object keys joined by dots, the lab shop's being authentication.token: each key but the
    last names an object, read in turn, and the last a string. A body that is not one object, a step through anything
    but an object, a key the reply does not hold, an empty field, an empty step or a longer path is no_session; a key
    on the path given twice, or a last value that is anything but a string with no escape, is bad_session."""
    if not reply.body:
        raise Stop("no_session")
    _one_span(reply)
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


def _past_599(reply: Reply, words: dict[str, Any] | None) -> bool:
    """A sign-in status past 599 in the upgrade mode, the one mode that passes `words`: STATUS_LINE takes three digits,
    and upgrade_v1 takes 100 to 599 or null."""
    return words is not None and reply.status is not None and reply.status > 599


def signed_session(a: dict[str, str], frame: bytearray, held: list[bytearray], out: dict[str, Any], key: str,
                   words: dict[str, Any] | None = None) -> bytearray:
    """Sign in with `frame` by the account's step: one POST of --path, its status put in out[key] whatever follows,
    and the session the reply gives, in a buffer the caller zeroes. Every buffer made here is put in `held` for the
    caller to zero on every path, and the frame, the body, the request and the reply are zeroed once used. With
    `words` (the upgrade mode) the session cookie's five words (cookie_words) are put in it, read before
    the reply is zeroed; the sign-in and swap modes pass none, so their lines are as they were."""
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
    # The upgrade mode alone (_past_599): a sign-in status past 599 is printed as null and ends the run as bad_reply on
    # every path, the reader's own word given up when it stopped after the status line, so upgrade_v1 never refuses
    # the line. The reply's buffer is in `held`.
    try:
        exchange(a, post, first)
    except Stop:
        if not _past_599(first, words):
            raise
    finally:
        zero(post)
        out[key] = None if _past_599(first, words) else first.status
    if _past_599(first, words):
        raise Stop("bad_reply")
    spans: list[tuple[int, int, int]] = []
    session = take_session(a, first, spans if words is not None else None)
    held.append(session)
    if words is not None and spans:
        words.update(cookie_words(a, first.buffer, spans[0]))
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


def open_to_anyone(a: dict[str, str], held: list[bytearray]) -> bool:
    """Whether the check path answers the check's request 2xx with no session header at all, which a page anyone may read
    does, so a 2xx there says nothing of the login. A failure of this request ends the run in its own word."""
    third = Reply()
    held.append(third.buffer)
    exchange(a, _joined([request_head(a, "GET", a["check_path"]), b"Connection: close\r\n\r\n"]), third)
    return 200 <= third.status < 300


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
        harden()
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
        elif open_to_anyone(a, held):
            out["error"] = "check_open"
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

SWAP_KEYS = ("owner_signin_status", "actor_signin_status", "checks", "rounds", "error", "nonce")
SEND_KEYS = ("status", "body_sha256", "body_bytes", "marker_seen")
SWAP_WHO = ("owner", "actor", "none")
# The sign-in step's flags, then the object's method and path; --marker may be left out.
SWAP_FLAGS = (*SIGNIN_FLAGS, "--request-method", "--request-path")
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
    """--swap, the sign-in step's flags, --request-method and --request-path, each once, and
    --marker at most once, checked as signin_arguments checks them. Raises Stop as signin_arguments does."""
    a = signin_arguments(argv, "--swap", SWAP_FLAGS, SWAP_OPTIONAL)
    if a["request_method"] not in SWAP_METHODS:
        raise Stop("bad_argument")
    if len(a["request_path"]) > REQUEST_PATH_MAX or REQUEST_PATH.fullmatch(a["request_path"]) is None:
        raise Stop("bad_argument")
    if "marker" in a and MARKER.fullmatch(a["marker"]) is None:
        raise Stop("bad_argument")
    return a


def answered(status: int | None) -> bool:
    return status is not None and 200 <= status < 300


def check_sessions(a: dict[str, str], owner: bytearray, actor: bytearray, held: list[bytearray], checks: list[dict[str, int | None]],
                   last: bool = False) -> None:
    """Ask the check path as the owner, as the actor and with no session, one GET each, following no redirect, and put
    the three statuses in `checks`. The swap and seed modes run it before their reads and after them.

    Before the reads it raises Stop("check_refused") unless both sessions got a 2xx, and exchange's Stop as every send
    does. After them (`last`) it raises neither, and a request with no whole reply is None: the reads are done, and a
    run that failed here would throw away what the actor was already shown to read."""
    one: dict[str, int | None] = {}
    for who, session in zip(SWAP_WHO, (owner, actor, None), strict=True):
        parts: list[bytes | bytearray | memoryview] = [request_head(a, "GET", a["check_path"])]
        if session is not None:
            parts += [session_header(a, session), session, b"\r\n"]
        request = _joined([*parts, b"Connection: close\r\n\r\n"])
        held.append(request)
        reply = Reply()
        held.append(reply.buffer)
        one[who] = None
        try:
            exchange(a, request, reply)
            one[who] = reply.status
        except Stop:
            if not last:
                raise
        finally:
            zero(request)
            zero(reply.buffer)
    checks.append(one)
    if not last and not (answered(one["owner"]) and answered(one["actor"])):
        raise Stop("check_refused")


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
    round finished before a failure, and is null when the run ended before both sessions got a 2xx on the check path;
    `checks` is null when it ended before both sign-ins went through."""
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {**dict.fromkeys(SWAP_KEYS), "nonce": nonce}
    held: list[bytearray] = []
    try:
        harden()
        a = swap_arguments(argv)
        frames = [read_frame(sys.stdin.buffer.raw, last=False)]
        held.append(frames[0])
        frames.append(read_frame(sys.stdin.buffer.raw))
        held.append(frames[1])
        owner = signed_session(a, frames[0], held, out, "owner_signin_status")
        actor = signed_session(a, frames[1], held, out, "actor_signin_status")
        checks: list[dict[str, int | None]] = []
        out["checks"] = checks
        check_sessions(a, owner, actor, held, checks)
        rounds: list[dict[str, Any]] = []
        out["rounds"] = rounds
        for count in range(ROUNDS):
            if count:
                time.sleep(GAP_SECONDS)
            rounds.append(dict(zip(SWAP_WHO, (swap_read(a, owner, held), swap_read(a, actor, held), swap_read(a, None, held)),
                                   strict=True)))
        check_sessions(a, owner, actor, held, checks, last=True)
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


# --- list mode (--swaplist) -------------------------------------------------------------------------------------------
# the swap mode's read of up to OBJECTS_MOST objects with one pair of sign-ins. Each
# object has a check of both sessions before it and one after it, so what it shows rests on nothing another object got.

SWAPLIST_KEYS = ("owner_signin_status", "actor_signin_status", "check", "objects", "stopped", "error", "nonce")
SWAPLIST_ROW_KEYS = ("rounds", "check", "ended")
SWAPLIST_FLAGS = (*SIGNIN_FLAGS, "--objects")
OBJECTS_MOST = 25
OBJECTS_WORD_MAX = OBJECTS_MOST * (REQUEST_PATH_MAX + 128)  # no longer word is parsed
# The words one object can end in, exchange's own, and the word of one that was not started.
OBJECT_WORDS = ("refused", "tls_failed", "timeout", "bad_reply", "reply_too_large")
NOT_READ = "not_read"
LIST_STOPPED = ("time", "session", "replies")  # why a list ended before its last object
ODD_IN_A_ROW = 2
# One object at the slowest: its rounds and the check after it, each send at its deadline, and the waits between rounds.
OBJECT_SECONDS = (ROUNDS + 1) * len(SWAP_WHO) * DEADLINE_SECONDS + (ROUNDS - 1) * GAP_SECONDS
LIST_SECONDS = 870  # the list's own bound, inside the 900 its profile gives the container


def list_clock() -> float:
    return time.monotonic()


def swaplist_arguments(argv: list[str]) -> tuple[dict[str, str], list[dict[str, str]]]:
    """--swaplist, the sign-in step's flags and --objects, each once, checked as signin_arguments checks them; and the
    objects, each a path and a marker the swap mode takes. Raises Stop as signin_arguments does."""
    a = signin_arguments(argv, "--swaplist", SWAPLIST_FLAGS)
    if len(a["objects"]) > OBJECTS_WORD_MAX:
        raise Stop("bad_argument")
    try:
        objects = json.loads(a["objects"])
    except (ValueError, RecursionError):
        raise Stop("bad_argument") from None
    if type(objects) is not list or not 1 <= len(objects) <= OBJECTS_MOST:
        raise Stop("bad_argument")
    for one in objects:
        if type(one) is not dict or sorted(one) != ["marker", "object"] or not all(type(value) is str for value in one.values()):
            raise Stop("bad_argument")
        if len(one["object"]) > REQUEST_PATH_MAX or REQUEST_PATH.fullmatch(one["object"]) is None or MARKER.fullmatch(one["marker"]) is None:
            raise Stop("bad_argument")
    if len({one["object"] for one in objects}) != len(objects) \
            or json.dumps(objects, separators=(",", ":"), sort_keys=True, ensure_ascii=True) != a["objects"]:
        raise Stop("bad_argument")
    return a, objects


def read_objects(a: dict[str, str], objects: list[dict[str, str]], owner: bytearray, actor: bytearray, held: list[bytearray],
                 begun: float, out: dict[str, Any]) -> None:
    """Read each object, put one row for each given in out["objects"], and say in out["stopped"] why the rest were not read."""
    rows: list[dict[str, Any]] = [{"rounds": None, "check": None, "ended": NOT_READ} for _one in objects]
    out["objects"] = rows
    odd = 0
    kept = len(held)
    for row, one in zip(rows, objects, strict=True):
        # What the last object held is zeroed and let go, so a long list holds one object's replies at a time.
        for buffer in held[kept:]:
            zero(buffer)
        del held[kept:]
        if LIST_SECONDS - (list_clock() - begun) < OBJECT_SECONDS:
            out["stopped"] = "time"
            break
        row.update(rounds=[], ended=None)
        wanted = {**a, "request_method": "GET", "request_path": one["object"], "marker": one["marker"]}
        try:
            for count in range(ROUNDS):
                if count:
                    time.sleep(GAP_SECONDS)
                row["rounds"].append(dict(zip(SWAP_WHO, (swap_read(wanted, owner, held), swap_read(wanted, actor, held),
                                                         swap_read(wanted, None, held)), strict=True)))
        except Stop as stop:
            row["ended"] = stop.word
        checks: list[dict[str, int | None]] = []
        check_sessions(a, owner, actor, held, checks, last=True)
        row["check"] = checks[0]
        odd = odd + 1 if row["ended"] is not None else 0
        if one is objects[-1]:
            break
        if not (answered(row["check"]["owner"]) and answered(row["check"]["actor"])):
            out["stopped"] = "session"
            break
        if odd == ODD_IN_A_ROW:
            out["stopped"] = "replies"
            break
    if all(row["ended"] is not None for row in rows):
        raise Stop(rows[0]["ended"])


def swaplist(argv: list[str]) -> int:
    """The list mode: print one line of SWAPLIST_KEYS and return 0, whatever its word, as swap does. `objects` is null when
    the run ended before both sessions got a 2xx on the check path."""
    begun = list_clock()
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {**dict.fromkeys(SWAPLIST_KEYS), "nonce": nonce}
    held: list[bytearray] = []
    try:
        harden()
        a, objects = swaplist_arguments(argv)
        frames = [read_frame(sys.stdin.buffer.raw, last=False)]
        held.append(frames[0])
        frames.append(read_frame(sys.stdin.buffer.raw))
        held.append(frames[1])
        owner = signed_session(a, frames[0], held, out, "owner_signin_status")
        actor = signed_session(a, frames[1], held, out, "actor_signin_status")
        checks: list[dict[str, int | None]] = []
        try:
            check_sessions(a, owner, actor, held, checks)
        finally:
            out["check"] = checks[0] if checks else None
        read_objects(a, objects, owner, actor, held, begun, out)
    except Stop as stop:
        out["error"] = stop.word
    except Exception:
        out = {**dict.fromkeys(SWAPLIST_KEYS), "error": "fault", "nonce": nonce}
    finally:
        for buffer in held:
            zero(buffer)
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


# --- seed mode (--seed) -----------------------------------------------------------------------------------------------
# The swap mode's witness is a marker the target
# serves, so the target decides it. Here the tool makes its own witness, a canary of CANARY_BYTES random bits, after
# both sign-ins, writes it into the object through the owner's session with one PATCH, and then reads the object as the
# swap mode does, but with GET alone, saying per read whether the body holds the canary. The actor's request never
# carries the canary, so no echo of it can hold it. The line carries the canary's SHA-256, never the canary.

SEED_KEYS = ("owner_signin_status", "actor_signin_status", "checks", "seed_status", "canary_sha256", "rounds", "error", "nonce")
SEED_READ_KEYS = ("status", "body_sha256", "body_bytes", "canary_seen")
# The sign-in step's flags, then the object's path and the one JSON member the write sets: no
# method (the write is PATCH and the reads GET) and no marker (the canary is the one witness).
SEED_FLAGS = (*SIGNIN_FLAGS, "--request-path", "--seed-field")
# One JSON member name: a letter or _ first, so it needs no escaping in the body and reads as no number or path.
SEED_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
CANARY_BYTES = 16  # 128 random bits, written as 32 lower-case hexadecimal characters
LOWER_HEX = b"0123456789abcdef"


def seed_arguments(argv: list[str]) -> dict[str, str]:
    """--seed, the sign-in step's flags, --request-path and --seed-field, each once, checked as
    swap_arguments checks them. Raises Stop as signin_arguments does."""
    a = signin_arguments(argv, "--seed", SEED_FLAGS)
    if len(a["request_path"]) > REQUEST_PATH_MAX or REQUEST_PATH.fullmatch(a["request_path"]) is None:
        raise Stop("bad_argument")
    if SEED_FIELD.fullmatch(a["seed_field"]) is None:
        raise Stop("bad_argument")
    return a


def new_canary(held: list[bytearray]) -> bytearray:
    """CANARY_BYTES of the operating system's randomness as lower-case hexadecimal, in a buffer put in `held` for the
    caller to zero. The raw bytes are copied into a buffer of their own and zeroed once written out; the immutable
    copy secrets.token_bytes returns cannot be zeroed and is dropped at once."""
    raw = bytearray(secrets.token_bytes(CANARY_BYTES))
    held.append(raw)
    canary = bytearray(2 * CANARY_BYTES)
    held.append(canary)
    for n, byte in enumerate(raw):
        canary[2 * n], canary[2 * n + 1] = LOWER_HEX[byte >> 4], LOWER_HEX[byte & 15]
    zero(raw)
    return canary


def seed_write(a: dict[str, str], owner: bytearray, canary: bytearray, held: list[bytearray], out: dict[str, Any]) -> None:
    """One PATCH of the object through the owner's session, with the body {"<seed field>":"<canary>"} and a JSON
    content type, to --address and --port alone, following no redirect; its status, whatever it is, put in
    out["seed_status"] as soon as it is read, even when the rest of the reply then fails, as signed_session puts a
    sign-in's. The request is zeroed once sent, and the reply as soon as its status is read."""
    body = _joined([b'{"', a["seed_field"].encode("ascii"), b'":"', canary, b'"}'])
    held.append(body)
    request = _joined([request_head(a, "PATCH", a["request_path"]), session_header(a, owner), owner,
                       b"\r\nContent-Type: application/json\r\nContent-Length: ", str(len(body)).encode("ascii"),
                       b"\r\nConnection: close\r\n\r\n", body])
    held.append(request)
    zero(body)
    reply = Reply()
    held.append(reply.buffer)
    try:
        exchange(a, request, reply)
    finally:
        zero(request)
        out["seed_status"] = reply.status
    zero(reply.buffer)


def seed_read(a: dict[str, str], session: bytearray | None, canary: bytearray, held: list[bytearray]) -> dict[str, Any]:
    """One GET of the object, with `session` or with none: its status, body hash and length, and whether the body holds
    the canary. A redirect is kept as its status and never followed."""
    parts: list[bytes | bytearray | memoryview] = [request_head(a, "GET", a["request_path"])]
    if session is not None:
        parts += [session_header(a, session), session, b"\r\n"]
    request = _joined([*parts, b"Connection: close\r\n\r\n"])
    held.append(request)
    reply = Reply()
    held.append(reply.buffer)
    try:
        exchange(a, request, reply)
    finally:
        zero(request)
    with memoryview(reply.buffer) as view:
        body = _joined([view[start:end] for start, end in reply.body])
    held.append(body)
    zero(reply.buffer)
    read = {"status": reply.status, "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body),
            "canary_seen": body.find(canary) >= 0}
    zero(body)
    return read


def seed(argv: list[str]) -> int:
    """The seed mode: print one line of SEED_KEYS and return 0, whatever its word, as swap does. The canary is made
    after both sessions were shown signed in, and its SHA-256 is on the line from then on; the write's status is on it once the write was
    answered, and the three rounds follow whatever that status is, so the judge reads a failed plant from a whole
    record. `rounds` holds each round finished before a failure."""
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {**dict.fromkeys(SEED_KEYS), "nonce": nonce}
    held: list[bytearray] = []
    try:
        harden()
        a = seed_arguments(argv)
        frames = [read_frame(sys.stdin.buffer.raw, last=False)]
        held.append(frames[0])
        frames.append(read_frame(sys.stdin.buffer.raw))
        held.append(frames[1])
        owner = signed_session(a, frames[0], held, out, "owner_signin_status")
        actor = signed_session(a, frames[1], held, out, "actor_signin_status")
        checks: list[dict[str, int | None]] = []
        out["checks"] = checks
        check_sessions(a, owner, actor, held, checks)
        if answered(checks[0]["none"]):
            raise Stop("check_open")  # nothing is written on a page that shows no session
        canary = new_canary(held)
        out["canary_sha256"] = hashlib.sha256(canary).hexdigest()
        seed_write(a, owner, canary, held, out)
        rounds: list[dict[str, Any]] = []
        out["rounds"] = rounds
        for _round in range(ROUNDS):
            time.sleep(GAP_SECONDS)
            rounds.append(dict(zip(SWAP_WHO, (seed_read(a, owner, canary, held), seed_read(a, actor, canary, held),
                                              seed_read(a, None, canary, held)), strict=True)))
        check_sessions(a, owner, actor, held, checks, last=True)
    except Stop as stop:
        out["error"] = stop.word
    except Exception:
        out = {**dict.fromkeys(SEED_KEYS), "error": "fault", "nonce": nonce}
    finally:
        for buffer in held:
            zero(buffer)
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


# --- upgrade mode (--upgrade) -----------------------------------------------------------------------------------------
# Sign in as one test account, read five closed words from the session cookie's attributes, then ask one
# WebSocket endpoint for a socket ROUNDS times, GAP_SECONDS apart, each time four handshakes on fresh connections
# (UPGRADE_WHO): signed in with the target's own Origin and Sec-Fetch-Site same-origin; signed in with FOREIGN_ORIGIN
# and no Fetch Metadata, Chrome's shape; signed in with FOREIGN_ORIGIN and Sec-Fetch-Site cross-site, Firefox's shape;
# and with no session, FOREIGN_ORIGIN and no Fetch Metadata. Each handshake's reply is read to its head
# alone and the connection closed; no frame is ever written. The module docstring's rules for the sign-in hold here
# too; nothing in this part prints, logs or raises a header value, a body, a cookie attribute or a secret.

UPGRADE_KEYS = ("signin_status", "samesite", "secure", "partitioned", "path", "kept", "rounds", "error", "nonce")
HANDSHAKE_KEYS = ("status", "upgrade_ok", "accept_ok", "head_sha256", "head_bytes", "request_sha256")
# Each round's handshakes, in order. The no-session one sends no Fetch Metadata:
# it is the control that the socket opens to anyone, and the unmarked shape is the one every
# Fetch Metadata policy lets in, so the endpoint alone can refuse it, the stricter control. It speaks for the plain
# shape alone: the judge reads the marked shape open alone as inconclusive, since no control of that shape is
# sent.
UPGRADE_WHO = ("own", "foreign_plain", "foreign_fetch", "none")
# The mode's error words: SIGNIN_ERRORS but check_refused and check_open, as the mode sends no check, and two of its own:
#   not_cookie_session  the step's session is not a cookie sent as itself (--session-kind cookie with --session-send
#                       header), refused before any connection: a browser on another site rides a cookie the server
#                       set, never a bearer, nor a bearer sent as a cookie the server never set
#   head_too_large      a handshake's reply head ran past UPGRADE_HEAD_MAX; that handshake records no hash
# SIGNIN_ERRORS stays the sign-in mode's own list, which knight.parse holds equal to it.
UPGRADE_ERRORS = (*(word for word in SIGNIN_ERRORS if word not in ("check_refused", "check_open")), "not_cookie_session", "head_too_large")
# The sign-in step's flags but the check path, then the socket's path, each once.
UPGRADE_FLAGS = (*(flag for flag in SIGNIN_FLAGS if flag != "--check-path"), "--socket-path")
# The Origin of the foreign and no-session handshakes: a name under .invalid (RFC 2606), which no flag can change.
FOREIGN_ORIGIN = b"https://knight-foreign.invalid"
# The Fetch Metadata the marked handshakes carry, after their Origin: Sec-Fetch-Site same-origin from the target's own
# page and cross-site from another site's (Fetch Metadata section 2.3), Sec-Fetch-Mode the request's mode, websocket
# (2.2 and the WebSockets standard's section 2.2, step 2), and Sec-Fetch-Dest empty, as a handshake sets no
# destination (2.1); no Sec-Fetch-User, which goes on navigations alone (2.4). The marked shape is Firefox's; Safari
# sends Dest websocket; Chrome sends no Sec-Fetch-* line on a handshake, which is what foreign_plain is. The field
# guide's M3b-pr10 to-verify.md holds the sources, items 1 to 6 of its Fetch Metadata section, and its per-engine rows.
FETCH_SITE_OWN = b"same-origin"
FETCH_SITE_FOREIGN = b"cross-site"
FETCH_MODE = b"websocket"
FETCH_DEST = b"empty"
ACCEPT_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  # RFC 6455 section 1.3
UPGRADE_KEY_BYTES = 16  # the Sec-WebSocket-Key's random bytes, new for every handshake (RFC 6455 section 4.1)
UPGRADE_HEAD_MAX = 16 * 1024  # the most bytes of one handshake's reply head, its blank line included
# What request_sha256 covers in the session's place, so no hash on the line is of the session.
SESSION_PLACEHOLDER = b"[session]"
SAMESITE_WORDS = (b"none", b"lax", b"strict")
# The socket's path: the profile's object_path rule (knight.profile.OBJECT_PATH, which a test holds this equal to), so
# no "//" before the query, no "." or ".." segment and no "%" escape. A browser resolves dot segments and escapes
# before it sends a request and before it path-matches a cookie, so the path word is computed on the path one sends.
SOCKET_PATH = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?(?:[/?]|$))/[A-Za-z0-9._~/-]{0,512}(?:\?[A-Za-z0-9._~=&-]{1,256})?")
# A byte that makes a browser ignore a whole Set-Cookie: a control character other than the tab (RFC 6265bis section
# 5.6, step 1). A bare line feed is one, as _head splits lines only where a carriage return comes before it.
COOKIE_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
# Max-Age's form, bounded at 18 digits: Python refuses int() of more than 4,300 digits, and that was the target's way to
# pick the fault word. A longer value is not of the form, so the cookie reads as not kept and nothing raises.
MAX_AGE = re.compile(rb"-?[0-9]{1,18}")


def upgrade_arguments(argv: list[str]) -> dict[str, str]:
    """--upgrade, the sign-in step's flags but --check-path, and --socket-path, each once, checked as
    signin_arguments checks them, the socket's path held to SOCKET_PATH and the swap's bound. Raises Stop as
    signin_arguments does, then not_cookie_session for a session other than a cookie sent as itself."""
    a = signin_arguments(argv, "--upgrade", UPGRADE_FLAGS)
    if len(a["socket_path"]) > REQUEST_PATH_MAX or SOCKET_PATH.fullmatch(a["socket_path"]) is None:
        raise Stop("bad_argument")
    if a["session_kind"] != "cookie" or a["session_send"] != "header":
        raise Stop("not_cookie_session")
    return a


def _default_path(uri_path: str) -> bytes:
    """RFC 6265 section 5.1.4's default-path of the sign-in step's path."""
    if not uri_path.startswith("/") or uri_path.count("/") == 1:
        return b"/"
    return uri_path[:uri_path.rfind("/")].encode("ascii")


def _path_match(request_path: bytes, cookie_path: bytes) -> bool:
    """RFC 6265 section 5.1.4's path-match."""
    if request_path == cookie_path:
        return True
    return request_path.startswith(cookie_path) and (
        cookie_path.endswith(b"/") or request_path[len(cookie_path):len(cookie_path) + 1] == b"/")


def cookie_words(a: dict[str, str], buffer: bytearray, spans: tuple[int, int, int]) -> dict[str, Any]:
    """The five closed words of the session cookie's Set-Cookie, whose (start, stop, end) is `spans` (_cookie), each a
    word this tool picks and never the header's text. The attributes, buffer[stop:end], hold no byte of the session;
    the whole value, buffer[start:end], is read in place for control bytes alone. Attribute names are matched
    case-insensitively after trimming spaces and tabs:
      samesite     none, lax or strict (the value case-insensitive), absent with no SameSite, and other for any other
                   value or for SameSite named twice
      secure       whether a Secure attribute is present
      partitioned  whether a Partitioned attribute is present
      path         covers when the cookie-path path-matches --socket-path without its query (RFC 6265 section 5.1.4),
                   else outside. The cookie-path is the Path attribute's value, or with no Path, or one that is empty
                   or does not begin with "/" (section 5.2.4), the default-path of --path; Path named twice is outside.
      kept         whether a browser would store the cookie at all (_kept); false means the other four words describe
                   a cookie no browser would send."""
    start, stop, end = spans
    samesite: list[bytes] = []
    paths: list[bytes] = []
    domains: list[bytes] = []
    max_ages: list[bytes] = []
    expires: list[bytes] = []
    secure = partitioned = False
    with memoryview(buffer) as view:
        control = COOKIE_CONTROL.search(view[start:end]) is not None
        for part in bytes(view[stop:end]).split(b";")[1:]:
            name, _, value = part.partition(b"=")
            name, value = name.strip(b" \t").lower(), value.strip(b" \t")
            if name == b"samesite":
                samesite.append(value.lower())
            elif name == b"secure":
                secure = True
            elif name == b"partitioned":
                partitioned = True
            elif name == b"path":
                paths.append(value)
            elif name == b"domain":
                domains.append(value)
            elif name == b"max-age":
                max_ages.append(value)
            elif name == b"expires":
                expires.append(value)
    if not samesite:
        same = "absent"
    elif len(samesite) == 1 and samesite[0] in SAMESITE_WORDS:
        same = samesite[0].decode("ascii")
    else:
        same = "other"
    if len(paths) > 1:
        covers = False
    else:
        cookie_path = paths[0] if paths and paths[0].startswith(b"/") else _default_path(a["path"])
        covers = _path_match(a["socket_path"].partition("?")[0].encode("ascii"), cookie_path)
    kept = not control and _kept(a, secure, paths, domains, max_ages, expires)
    return {"samesite": same, "secure": secure, "partitioned": partitioned, "path": "covers" if covers else "outside",
            "kept": kept}


def _kept(a: dict[str, str], secure: bool, paths: list[bytes], domains: list[bytes], max_ages: list[bytes],
          expires: list[bytes]) -> bool:
    """Whether a browser would store the session cookie, given each attribute's trimmed values in order; the caller
    has already made it false for a control byte (RFC 6265bis section 5.6, step 1). Where this is stricter than a
    browser it can only turn a reproduced verdict into an inconclusive one, never the other way."""
    host = a["server_name"].lower().encode("ascii")
    # Domain (RFC 6265 section 5.2.3): named twice is refused here, where a browser takes the last.
    if len(domains) > 1:
        return False
    # An empty value is ignored (5.2.3); otherwise one leading "." is dropped and the value lowercased.
    if domains and domains[0]:
        domain = domains[0].removeprefix(b".").lower()
        # A domain with no dot that is not the host is refused, standing in for the public suffix list (5.3 step 5),
        # which this tool does not carry.
        if b"." not in domain and domain != host:
            return False
        # Domain-match (5.1.3): the host itself, or a name the host ends in after a dot, the host not an address.
        try:
            ipaddress.ip_address(a["server_name"])
            address = True
        except ValueError:
            address = False
        if domain != host and (address or not host.endswith(b"." + domain)):
            return False
    # Max-Age (5.2.2): named twice, or a value not of its form, is refused here, where a browser ignores a bad one; a
    # value at or below zero expires the cookie at once.
    if len(max_ages) > 1 or (max_ages and MAX_AGE.fullmatch(max_ages[0]) is None):
        return False
    if max_ages and int(max_ages[0]) <= 0:
        return False
    # Expires, read only with no Max-Age (5.3 step 3): named twice, a date that does not parse or names no zone, or a
    # date at or before now (an expired cookie is evicted, 5.3) is refused.
    if not max_ages and expires:
        if len(expires) > 1:
            return False
        try:
            when = email.utils.parsedate_to_datetime(expires[0].decode("latin-1"))
        except (TypeError, ValueError, IndexError, OverflowError):
            return False
        if when.tzinfo is None or when <= datetime.datetime.now(datetime.timezone.utc):
            return False
    # Name prefixes, matched case-insensitively (RFC 6265bis sections 4.1.3 and 5.4): __Secure- needs Secure, and
    # __Host- needs Secure, no Domain attribute at all and exactly one Path, of "/".
    name = a["session_name"].lower()
    if name.startswith("__secure-") and not secure:
        return False
    return not (name.startswith("__host-") and (not secure or domains or paths != [b"/"]))


def read_head(sock: socket.socket, deadline: float, reply: Reply) -> None:
    """Read one reply's head, through its first blank line, into `reply`, whose buffer is UPGRADE_HEAD_MAX bytes, and
    no further: any byte a read returned past the blank line, a frame a server sent in the 101's packet among them, is
    zeroed and dropped, and reply.size is the head's length. Unlike receive it takes a 1xx, which is what it asks for.
    Raises Stop: head_too_large when the buffer fills with no blank line, timeout past the deadline, bad_reply for a
    connection closed before the blank line or a head out of form."""
    buf = reply.buffer
    with memoryview(buf) as view:
        while True:
            end = buf.find(b"\r\n\r\n", 0, reply.size)
            if end >= 0:
                buf[end + 4:reply.size] = bytes(reply.size - end - 4)
                reply.size = end + 4
                _head(reply, end)
                return
            if reply.size >= len(buf):
                raise Stop("head_too_large")
            left = deadline - time.monotonic()
            if left <= 0:
                raise Stop("timeout")
            sock.settimeout(min(SOCKET_SECONDS, left))
            count = sock.recv_into(view[reply.size:])
            if not count:
                raise Stop("bad_reply")
            reply.size += count


def handshake(a: dict[str, str], origin: bytes, site: bytes | None, session: bytearray | None,
              held: list[bytearray], words: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """One opening handshake for --socket-path with `origin`, Sec-Fetch-Site `site`, and with `session` or with none,
    on a connection of its own that is closed once the reply's head is read. With a `site` the three Fetch Metadata
    lines go on the handshake, over http too, where a browser sends them over wss alone: the judge never calls an
    http call reproduced. With None no Sec-Fetch-* line is written at all. Raises Stop("bad_reply") for a reply status
    over 599, which upgrade_v1 would refuse, once the head is read. Returns the handshake's row, then whether the
    reply set the session's name again with words other than `words`, the sign-in's, or set it twice. The row holds its status, whether the reply holds Upgrade: websocket and a
    Connection header with the token upgrade, whether its Sec-WebSocket-Accept is the key's (None when the status is
    not 101), the head's hash and length, and the request's hash with SESSION_PLACEHOLDER in the session's place.
    Nothing is written after the request: no frame."""
    key = base64.b64encode(secrets.token_bytes(UPGRADE_KEY_BYTES))
    fixed = (request_head(a, "GET", a["socket_path"]) + b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
             b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + key + b"\r\nOrigin: " + origin + b"\r\n")
    if site is not None:
        fixed += (b"Sec-Fetch-Site: " + site + b"\r\nSec-Fetch-Mode: " + FETCH_MODE + b"\r\nSec-Fetch-Dest: " + FETCH_DEST
                  + b"\r\n")
    shown = hashlib.sha256(fixed)
    parts: list[bytes | bytearray | memoryview] = [fixed]
    if session is not None:
        carry = session_header(a, session)
        parts += [carry, session, b"\r\n"]
        shown.update(carry + SESSION_PLACEHOLDER + b"\r\n")
    request = _joined([*parts, b"\r\n"])
    shown.update(b"\r\n")
    held.append(request)
    reply = Reply(UPGRADE_HEAD_MAX)
    held.append(reply.buffer)
    try:
        exchange(a, request, reply, read=read_head)
    finally:
        zero(request)
    # The upgrade mode alone: a status past 599 ends the run here, the head read and its buffer held for zeroing, so the
    # line never holds a status upgrade_v1 refuses. The sign-in and swap modes keep STATUS_LINE's three digits.
    if reply.status > 599:
        raise Stop("bad_reply")
    accept = base64.b64encode(hashlib.sha1(key + ACCEPT_GUID, usedforsecurity=False).digest())
    with memoryview(reply.buffer) as view:
        upgrades = [bytes(view[s:e]).lower() for s, e in reply.values(b"upgrade")]
        tokens = [t.strip(b" \t").lower() for s, e in reply.values(b"connection") for t in bytes(view[s:e]).split(b",")]
        accepts = [bytes(view[s:e]) for s, e in reply.values(b"sec-websocket-accept")]
        head_sha256 = hashlib.sha256(view[:reply.size]).hexdigest()
    # A browser's jar holds what the latest reply set for a name, so a reply that sets the session's name again with
    # other words, or twice, leaves the sign-in's words describing a cookie no browser still holds. Read before the
    # buffer is zeroed; the same words with any value, a rolling session, change nothing.
    named = _named_cookies(a, reply)
    moved = len(named) > 1 or any(cookie_words(a, reply.buffer, one[2:]) != words for one in named)
    size = reply.size
    zero(reply.buffer)
    return {"status": reply.status, "upgrade_ok": upgrades == [b"websocket"] and b"upgrade" in tokens,
            "accept_ok": accepts == [accept] if reply.status == 101 else None, "head_sha256": head_sha256,
            "head_bytes": size, "request_sha256": shown.hexdigest()}, moved


def upgrade(argv: list[str]) -> int:
    """The upgrade mode: print one line of UPGRADE_KEYS and return 0, whatever its word, as signin does. Each round
    holds four handshakes, UPGRADE_WHO in order. The cookie's words are null until the sign-in gives a session, and
    `rounds` holds each round finished before a failure, null when the run ended before the sign-in went through."""
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {**dict.fromkeys(UPGRADE_KEYS), "nonce": nonce}
    held: list[bytearray] = []
    try:
        harden()
        a = upgrade_arguments(argv)
        frame = read_frame(sys.stdin.buffer.raw)
        held.append(frame)
        words: dict[str, Any] = {}
        session = signed_session(a, frame, held, out, "signin_status", words)
        out.update(words)
        own = f"{a['scheme']}://{a['host_header']}".encode("ascii")
        asks = ((own, FETCH_SITE_OWN, session), (FOREIGN_ORIGIN, None, session),
                (FOREIGN_ORIGIN, FETCH_SITE_FOREIGN, session), (FOREIGN_ORIGIN, None, None))
        rounds: list[dict[str, Any]] = []
        out["rounds"] = rounds
        for count in range(ROUNDS):
            if count:
                time.sleep(GAP_SECONDS)
            row: dict[str, Any] = {}
            for who, (origin, site, carry) in zip(UPGRADE_WHO, asks, strict=True):
                row[who], moved = handshake(a, origin, site, carry, held, words)
                # Any of the twelve replies counts, the one with no session too: stricter, it can only make a verdict
                # inconclusive.
                if moved:
                    out["kept"] = False
            rounds.append(row)
    except Stop as stop:
        out["error"] = stop.word
    except Exception:
        out = {**dict.fromkeys(UPGRADE_KEYS), "error": "fault", "nonce": nonce}
    finally:
        for buffer in held:
            zero(buffer)
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str]) -> int:
    if argv[:1] == ["--seed"]:
        return seed(argv)
    if argv[:1] == ["--upgrade"]:
        return upgrade(argv)
    if argv[:1] == ["--swaplist"]:
        return swaplist(argv)
    return swap(argv) if argv[:1] == ["--swap"] else signin(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
