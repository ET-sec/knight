#!/usr/local/bin/python
"""github-org: Knight's own reader of one GitHub organization's settings (step one of the cloud lane).

It reads the settings of the one organization the signed scope's cloud_subjects entry names, the call's subject, and
changes nothing. It sends exactly two requests, the second only once the first was answered whole for that subject:

    GET /orgs/<organization> HTTP/1.1
    GET /orgs/<organization>/actions/permissions/workflow HTTP/1.1

Both paths are built here from --organization alone, and no flag names a host: HOST is the one host both go to and the
one name its certificate is checked against, so no argument can hand the token to another server. A token that can read
more, or change something, still opens no more here: the bound on a call is these two fixed requests.

The rules this client holds, each by its own code:
- It dials --address and --port alone, the address the gate approved, over https alone: TLS 1.2 or later, the pinned
  bundle (BUNDLE) as the only trust list, the certificate checked for HOST before a byte is written (tls_failed).
- It reads one frame from standard input, the token alone (decision 0043 item 11: a four-byte big-endian length, then
  the token), 16 to 4096 bytes of printable ASCII with no space, and nothing after it. The frame is read once; the token
  and each request, built in a buffer of its own, are zeroed before a byte of output is written and on every path, and
  the token is in no argument, no environment variable and no word this client prints.
- It follows no redirect, and reads each reply by its framing as caldera-import does (the same code; tests/
  test_github_org_client.py holds the two equal), with a head of at most MAX_HEAD bytes and a body of at most MAX_BODY. One
  deadline of DEADLINE_SECONDS holds both requests.
- It starts its requests at least 1 / --rate seconds apart, the signed scope's per-target rate, as mcp-call does (Pace).
- Each reply is a whole 200 with one JSON object, sent as application/json, no key twice in it; the first names the
  subject as its login, in any case. Any other outcome writes one closed word (WORDS) to standard error, prints nothing
  and exits 1, so the run loop parses nothing: a 404 on the first says no such organization, or one the token cannot see.
- It prints one line of JSON for the github_org_v1 parser: HOST, and of each reply the settings SETTINGS names alone,
  never a reply whole (it holds a billing address, the plan and more). A setting GitHub did not send is left out, never
  filled in, and one it sent as null stands as null; one that is not true, false, null or a short word ends bad_reply.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from typing import Any

BUNDLE = "/opt/knight/cacert.pem"
HOST = "api.github.com"  # scope.CLOUD_PROVIDER_HOSTS names it too
USER_AGENT = "knight-github-org (authorized security test)"  # GitHub refuses a request without one
API_VERSION = "2022-11-28"
DEADLINE_SECONDS = 60  # both requests together, however slowly the server answers; the profile gives the container more
SOCKET_SECONDS = 15  # one socket operation
FRAME_HEADER = 4  # the frame's big-endian length, decision 0043 item 11
MIN_KEY = 16
MAX_KEY = 4096
MAX_BODY = 1024 * 1024  # each reply is a few kilobytes
MAX_HEAD = 64 * 1024  # the status line and the headers, their closing blank line included
MAX_REPLY = MAX_HEAD + MAX_BODY  # a chunked body's own framing counts here too
MAX_CHUNKS = 65536  # the most chunks a body may come in, so their spans stay a few megabytes
ORGANIZATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")  # scope.CLOUD_SUBJECT_ID, so no slash, query or line end
PORT = re.compile(r"[1-9][0-9]{0,4}")
RATE = re.compile(r"[1-9][0-9]{0,4}")
MIN_RATE, MAX_RATE = 1, 10000  # what the scope's schema allows
_rate_clock = time.monotonic
_sleep = time.sleep
FLAGS = ("--address", "--port", "--organization", "--rate")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-9][0-9][0-9])(?: [^\r\n]*)?")
TOKEN_CHARS = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
LENGTH = re.compile(rb"[0-9]{1,10}")
# A chunk's size line: its size in hex and an extension of at most 1000 bytes, the bound _chunks holds a line with no end
# yet to, so no server can make the reader match one long line again on every read.
CHUNK = re.compile(rb"([0-9A-Fa-f]{1,8})(?:;[^\r\n]{0,1000})?\r\n")
JSON_TYPE = re.compile(rb"application/json(?:[ \t]*;.*)?", re.IGNORECASE)
WORD = re.compile(r"[a-z_]{1,32}")  # a setting that is a word, such as read, write or none
# The settings printed of each reply, in this order, and nothing else of it.
SETTINGS: dict[str, tuple[str, ...]] = {
    "organization": ("two_factor_requirement_enabled", "default_repository_permission", "members_can_create_repositories",
                     "members_can_create_public_repositories", "members_can_create_private_repositories",
                     "members_can_create_internal_repositories", "members_can_delete_repositories", "is_verified"),
    "workflow": ("default_workflow_permissions", "can_approve_pull_request_reviews"),
}
# The words this client ends with, each on standard error alone.
WORDS = ("bad_argument", "bad_frame", "refused", "tls_failed", "timeout", "bad_reply", "reply_too_large", "redirect",
         "unauthorized", "forbidden", "not_found", "other_status", "not_the_subject", "fault")


class Stop(Exception):
    """The run ends with one word of WORDS. It carries the word alone."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def arguments(argv: list[str]) -> dict[str, str]:
    """Each flag of FLAGS once, each value of its form, and nothing else. --address is an IP address in canonical form with
    no zone, --port a port, --organization the scope's cloud subject id and --rate a whole number of requests a second from
    MIN_RATE to MAX_RATE. Raises Stop("bad_argument")."""
    if len(argv) != 2 * len(FLAGS):
        raise Stop("bad_argument")
    a: dict[str, str] = {}
    for flag, value in zip(argv[::2], argv[1::2], strict=True):
        if flag not in FLAGS or flag in a:
            raise Stop("bad_argument")
        a[flag] = value
    address, port, organization, rate = a["--address"], a["--port"], a["--organization"], a["--rate"]
    try:
        if "%" in address or str(ipaddress.ip_address(address)) != address:
            raise Stop("bad_argument")
    except ValueError:
        raise Stop("bad_argument") from None
    if PORT.fullmatch(port) is None or not 1 <= int(port) <= 65535 or ORGANIZATION.fullmatch(organization) is None:
        raise Stop("bad_argument")
    if RATE.fullmatch(rate) is None or not MIN_RATE <= int(rate) <= MAX_RATE:
        raise Stop("bad_argument")
    return {"address": address, "port": port, "organization": organization, "rate": rate}


class Pace:
    """The spacing of one call's requests, github_repos.py's too: `rate` is --rate as `arguments` returned it."""

    def __init__(self, rate: str) -> None:
        self.gap = 1 / int(rate)
        self.next_start: float | None = None

    def wait(self) -> None:
        """Wait until the gap has passed since the last request started, so one call starts no more than the signed
        scope's per-target rate; time a request took counts toward that wait. What is spaced is the start, before the
        connection is made. After a wait the clock is read again, so a late wake brings no request nearer the one before."""
        now = _rate_clock()
        if self.next_start is not None and now < self.next_start:
            _sleep(self.next_start - now)
            now = _rate_clock()
        self.next_start = now + self.gap


def _fill(stream: Any, buffer: bytearray) -> int:
    got = 0
    with memoryview(buffer) as view:
        while got < len(buffer):
            count = stream.readinto(view[got:])
            if not count:
                break
            got += count
    return got


def read_frame(stream: Any) -> bytearray:
    """The one frame of `stream`, the key alone, in a buffer the caller zeroes. Raises Stop("bad_frame") for a short
    header, a length out of MIN_KEY to MAX_KEY (refused before any byte of it is read), fewer bytes than the length, any
    byte after them, or a byte outside printable ASCII with no space. Every byte read past the header is zeroed before
    a refusal."""
    header = bytearray(FRAME_HEADER)
    if _fill(stream, header) != FRAME_HEADER:
        raise Stop("bad_frame")
    length = int.from_bytes(header, "big")
    if not MIN_KEY <= length <= MAX_KEY:
        raise Stop("bad_frame")
    key, after = bytearray(length), bytearray(1)
    try:
        if _fill(stream, key) != length or _fill(stream, after):
            raise Stop("bad_frame")
        if any(not 0x21 <= byte <= 0x7E for byte in key):
            raise Stop("bad_frame")
    except BaseException:
        zero(key)
        raise
    finally:
        zero(after)
    return key


def request(path: str, port: str, key: bytearray) -> bytearray:
    """One GET of `path` with the token, in a buffer the caller zeroes. The Host header names HOST, with the port unless it
    is 443."""
    host = HOST if port == "443" else f"{HOST}:{port}"
    head = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: application/vnd.github+json\r\n"
            f"X-GitHub-Api-Version: {API_VERSION}\r\nConnection: close\r\nAuthorization: Bearer ").encode("ascii")
    out = bytearray(len(head) + len(key) + 4)
    at = len(head)
    out[:at] = head
    out[at:at + len(key)] = key
    out[at + len(key):] = b"\r\n\r\n"
    return out


class Reply:
    """One reply read into a buffer of MAX_REPLY + 1 bytes: its status, its headers as (lower-case name, start, end)
    spans, and its body as spans; for a chunked body, where its next chunk starts, whether its last chunk was read and
    how many bytes its chunks hold. The caller zeroes `buffer`."""

    def __init__(self) -> None:
        self.buffer = bytearray(MAX_REPLY + 1)
        self.size = 0
        self.status: int | None = None
        self.headers: list[tuple[bytes, int, int]] = []
        self.body: list[tuple[int, int]] = []
        self.at = 0
        self.last = False
        self.total = 0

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


def _chunks(reply: Reply, end: int) -> bool:
    """Read the chunks of the reply's buffer up to `end` into its body spans, from where the last call stopped, so each
    byte is read once; True once the last chunk and the trailer after it are whole. Raises Stop: bad_reply for a chunk
    out of form or past MAX_CHUNKS, reply_too_large once the chunks hold more than MAX_BODY bytes."""
    buf = reply.buffer
    with memoryview(buf) as view:
        while not reply.last:
            m = CHUNK.match(view[:end], reply.at)
            if m is None:
                if buf.find(b"\r\n", reply.at, end) < 0 and end - reply.at < 1024:
                    return False
                raise Stop("bad_reply")
            size, at = int(m.group(1), 16), m.end()
            if size == 0:
                reply.at, reply.last = at, True
                break
            if at + size + 2 > end:
                return False
            if view[at + size:at + size + 2] != b"\r\n":
                raise Stop("bad_reply")
            reply.body.append((at, at + size))
            reply.total += size
            if reply.total > MAX_BODY:
                raise Stop("reply_too_large")
            if len(reply.body) > MAX_CHUNKS:
                raise Stop("bad_reply")
            reply.at = at + size + 2
        while True:
            stop = buf.find(b"\r\n", reply.at, end)
            if stop < 0:
                return False
            if stop == reply.at:
                return True
            reply.at = stop + 2


def receive(sock: socket.socket, deadline: float, reply: Reply) -> None:
    """Read one reply from `sock` into `reply` by its framing, Content-Length or chunked; a reply framed by the close
    alone is refused, since one cut short could not be told from a whole one. Each read searches only the bytes it
    added. Raises Stop: timeout past the deadline; reply_too_large past MAX_REPLY, or for a body past MAX_BODY, by its
    declared length before it is read; bad_reply for a reply out of form, a head past MAX_HEAD, or a close before the
    reply is whole."""
    buf = reply.buffer
    head_end, need = -1, None
    with memoryview(buf) as view:
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise Stop("timeout")
            sock.settimeout(min(SOCKET_SECONDS, left))
            before = reply.size
            count = sock.recv_into(view[reply.size:])
            if count == 0:
                raise Stop("bad_reply")
            reply.size += count
            if reply.size > MAX_REPLY:
                raise Stop("reply_too_large")
            if head_end < 0:
                head_end = buf.find(b"\r\n\r\n", max(0, before - 3), reply.size)
                if head_end < 0:
                    if reply.size > MAX_HEAD:
                        raise Stop("bad_reply")
                    continue
                if head_end + 4 > MAX_HEAD:
                    raise Stop("bad_reply")
                _head(reply, head_end)
                if reply.status is None or 100 <= reply.status < 200:
                    raise Stop("bad_reply")
                lengths = {bytes(view[s:e]) for s, e in reply.values(b"content-length")}
                codings = reply.values(b"transfer-encoding")
                if codings and (lengths or len(codings) > 1 or bytes(view[codings[0][0]:codings[0][1]]).lower() != b"chunked"):
                    raise Stop("bad_reply")
                if len(lengths) > 1 or any(LENGTH.fullmatch(v) is None for v in lengths):
                    raise Stop("bad_reply")
                if reply.status in (204, 304):
                    need = head_end + 4
                elif lengths:
                    length = int(lengths.pop())
                    if length > MAX_BODY:
                        raise Stop("reply_too_large")
                    need = head_end + 4 + length
                elif not codings:
                    raise Stop("bad_reply")
                reply.at = head_end + 4
            if need is not None:
                if reply.size >= need:
                    reply.body = [(head_end + 4, need)] if need > head_end + 4 else []
                    return
            elif _chunks(reply, reply.size):
                return


def tls_context() -> ssl.SSLContext:
    """BUNDLE alone as the trust list, never the machine's store, TLS 1.2 or later, the certificate and the name both
    checked, as PROTOCOL_TLS_CLIENT sets them and nothing here unsets."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    if context.verify_mode != ssl.CERT_REQUIRED or context.check_hostname is not True:
        raise RuntimeError("the TLS context must check the certificate and its name")
    return context


def exchange(a: dict[str, str], sent: bytearray, reply: Reply, deadline: float) -> None:
    """Send `sent` to --address and --port alone over TLS, the certificate checked for HOST before a byte is written, and
    read the one reply before `deadline`."""
    context = tls_context()
    left = deadline - time.monotonic()
    if left <= 0:
        raise Stop("timeout")
    try:
        sock = socket.create_connection((a["address"], int(a["port"])), min(SOCKET_SECONDS, left))
    except TimeoutError:
        raise Stop("timeout") from None
    except OSError:
        raise Stop("refused") from None
    try:
        sock.settimeout(max(0.01, min(SOCKET_SECONDS, deadline - time.monotonic())))
        try:
            sock = context.wrap_socket(sock, server_hostname=HOST)
        except TimeoutError:
            raise
        except OSError:
            raise Stop("tls_failed") from None
        sock.sendall(sent)
        receive(sock, deadline, reply)
    except TimeoutError:
        raise Stop("timeout") from None
    except OSError:
        raise Stop("bad_reply") from None
    finally:
        sock.close()


def word_for(status: int) -> str | None:
    """None for 200, the reply this client prints; else the closed word its status ends the run with."""
    if status == 200:
        return None
    if 300 <= status < 400:
        return "redirect"
    return {401: "unauthorized", 403: "forbidden", 404: "not_found"}.get(status, "other_status")


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An object whose keys each stand once: with a key twice, two readers could read two values out of one body."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a key stands twice")
    return found


def _no_constant(name: str) -> Any:
    raise ValueError("NaN and Infinity are no JSON")


def document(reply: Reply) -> dict[str, Any]:
    """The one JSON object of a 200 reply. Raises Stop: the word of any other status, else bad_reply for a body that was not
    sent as application/json once or is not one JSON object in UTF-8 with each key once."""
    word = word_for(reply.status or 0)
    if word is not None:
        raise Stop(word)
    with memoryview(reply.buffer) as view:
        kinds = [bytes(view[start:end]) for start, end in reply.values(b"content-type")]
        body = b"".join(view[start:end] for start, end in reply.body)
    if len(kinds) != 1 or JSON_TYPE.fullmatch(kinds[0]) is None:
        raise Stop("bad_reply")
    try:
        read = json.loads(body.decode("utf-8"), object_pairs_hook=_once, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise Stop("bad_reply") from None
    if not isinstance(read, dict):
        raise Stop("bad_reply")
    return read


def settings(part: str, read: dict[str, Any]) -> dict[str, Any]:
    """The settings SETTINGS names for `part`, each as GitHub sent it and none it did not send. Raises Stop("bad_reply") for
    one that is not true, false, null or a short word."""
    found = {name: read[name] for name in SETTINGS[part] if name in read}
    for value in found.values():
        if not (value is None or isinstance(value, bool) or (isinstance(value, str) and WORD.fullmatch(value))):
            raise Stop("bad_reply")
    return found


def main(argv: list[str]) -> int:
    held: list[bytearray] = []
    try:
        a = arguments(argv)
        key = read_frame(sys.stdin.buffer.raw)
        held.append(key)
        deadline = time.monotonic() + DEADLINE_SECONDS
        pace = Pace(a["rate"])

        def get(path: str) -> dict[str, Any]:
            pace.wait()
            sent, reply = request(path, a["port"], key), Reply()
            held.extend((sent, reply.buffer))
            try:
                exchange(a, sent, reply, deadline)
            finally:
                zero(sent)
            return document(reply)

        try:
            of = get(f"/orgs/{a['organization']}")
            login = of.get("login")
            # Its form first: str.lower folds a few letters outside ASCII onto ASCII ones.
            if (not isinstance(login, str) or ORGANIZATION.fullmatch(login) is None
                    or login.lower() != a["organization"].lower()):
                raise Stop("not_the_subject")
            workflow = get(f"/orgs/{a['organization']}/actions/permissions/workflow")
        finally:
            zero(key)
        line = {"knight-github-org": 1, "host": HOST, "organization": {"login": login} | settings("organization", of),
                "workflow": settings("workflow", workflow)}
        left = json.dumps(line).encode("ascii") + b"\n"
        # Every byte is written, however few one write takes; a write that takes none ends the run fault.
        out = sys.stdout.buffer
        while left:
            wrote = out.write(left)
            if not wrote:
                raise Stop("fault")
            left = left[wrote:]
        out.flush()
        return 0
    except Stop as stop:
        sys.stderr.write(stop.word + "\n")
        return 1
    except Exception:
        sys.stderr.write("fault\n")
        return 1
    finally:
        for buffer in held:
            zero(buffer)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
