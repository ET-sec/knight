#!/usr/local/bin/python
"""caldera-import: Knight's own client for one Apache Caldera server.

It reads one operation's event logs from the Caldera server the signed scope lists for the call's target and port
(scope caldera_servers, named by the harness as caldera_server) and starts nothing. It sends exactly one request:

    POST /api/v2/operations/<operation>/event-logs HTTP/1.1
    body {"enable_agent_output": false}

Caldera 5.3.0's handler for that route reads the operation's chain and returns one entry per link; it stores, schedules
and changes nothing, and with enable_agent_output false it reads no result file (app/api/v2/handlers/operation_api.py
30 and 179-182, app/objects/c_operation.py 353-354 and 390-406, at the 5.3.0 tag). The key is the server's whole-server
key for its group (a red or a blue key both reach every v2 route, and 5.3.0 has no narrower one), so the bound on what
an import does is this client's one fixed request, never the key (LIMITATIONS.md, "A Caldera key opens its whole server").

The rules this client holds, each by its own code:
- It dials --address and --port alone, the address the gate approved, over https alone: TLS 1.2 or later, the pinned
  bundle (BUNDLE) as the only trust list, the certificate and its name checked against --server-name, the call's
  target as the gate spells it (an IP address checked against the certificate's IP address names). A server on a
  private certificate authority fails closed (tls_failed).
- It reads one frame from standard input, the key alone (decision 0043 item 11: a four-byte big-endian length, then
  the key), 16 to 4096 bytes of printable ASCII with no space, and nothing after it. The frame is read once and zeroed
  on every path, the request that carries it is built in a buffer zeroed after it is sent, and the key is in no
  argument, no environment variable and no word this client prints.
- It follows no redirect and reads one reply, framed by its Content-Length or chunked, never by the close alone (a
  reply cut short could not be told from a whole one, and Caldera frames every reply by its length), with a head of at
  most MAX_HEAD bytes, a body of at most MAX_BODY and at most MAX_CHUNKS chunks. It prints a 200 reply's body to
  standard output unchanged, for the caldera_import_v1 parser. Any other outcome writes one closed word (WORDS) to
  standard error and exits 1, so the run loop parses nothing.
- --address and --server-name hold no IPv6 zone, as the gate's own spelling of a target holds none.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import sys
import time
from typing import Any

BUNDLE = "/opt/knight/cacert.pem"
USER_AGENT = "knight-caldera-import (authorized security test)"
DEADLINE_SECONDS = 60  # the one exchange, however slowly the server answers; the profile gives the container more
SOCKET_SECONDS = 15  # one socket operation
FRAME_HEADER = 4  # the frame's big-endian length, decision 0043 item 11
MIN_KEY = 16
MAX_KEY = 4096
MAX_BODY = 16 * 1024 * 1024  # parse.MAX_INPUT, the most the caldera_import_v1 parser reads
MAX_HEAD = 64 * 1024  # the status line and the headers, their closing blank line included
MAX_REPLY = MAX_HEAD + MAX_BODY  # a chunked body's own framing counts here too
MAX_CHUNKS = 65536  # the most chunks a body may come in, so their spans stay a few megabytes
BODY = b'{"enable_agent_output": false}'
OPERATION = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
PORT = re.compile(r"[1-9][0-9]{0,4}")
FLAGS = ("--address", "--server-name", "--port", "--operation")
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-9][0-9][0-9])(?: [^\r\n]*)?")
TOKEN_CHARS = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
LENGTH = re.compile(rb"[0-9]{1,10}")
# A chunk's size line: its size in hex and an extension of at most 1000 bytes, the bound _chunks holds a line with no end
# yet to, so no server can make the reader match one long line again on every read (both readers of 2.3b, the nit).
CHUNK = re.compile(rb"([0-9A-Fa-f]{1,8})(?:;[^\r\n]{0,1000})?\r\n")
# The words this client ends with, each on standard error alone.
WORDS = ("bad_argument", "bad_frame", "refused", "tls_failed", "timeout", "bad_reply", "reply_too_large", "redirect",
         "unauthorized", "forbidden", "not_found", "other_status", "fault")


class Stop(Exception):
    """The run ends with one word of WORDS. It carries the word alone."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def gate_spelling(target: str) -> str:
    """A target as the gate spells it, as the harness's records.canonical_target does: lower case, one trailing dot
    removed, an IP address canonical and an IPv4-mapped IPv6 address read as its IPv4 address (signin.py's rule)."""
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def arguments(argv: list[str]) -> dict[str, str]:
    """Each flag of FLAGS once, each value of its form, and nothing else. --address is an IP address in canonical form,
    --server-name a host name or an IP address once the gate's spelling folds it, --port a port and --operation a
    lower-case UUID. Raises Stop("bad_argument")."""
    if len(argv) != 2 * len(FLAGS):
        raise Stop("bad_argument")
    a: dict[str, str] = {}
    for flag, value in zip(argv[::2], argv[1::2], strict=True):
        if flag not in FLAGS or flag in a:
            raise Stop("bad_argument")
        a[flag] = value
    name, address, port, operation = gate_spelling(a["--server-name"]), a["--address"], a["--port"], a["--operation"]
    if "%" in address or "%" in name:
        raise Stop("bad_argument")
    try:
        if str(ipaddress.ip_address(address)) != address:
            raise Stop("bad_argument")
    except ValueError:
        raise Stop("bad_argument") from None
    if PORT.fullmatch(port) is None or not 1 <= int(port) <= 65535 or OPERATION.fullmatch(operation) is None:
        raise Stop("bad_argument")
    if NAME.fullmatch(name) is None:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            raise Stop("bad_argument") from None
    return {"name": name, "address": address, "port": port, "operation": operation}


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


def request(a: dict[str, str], key: bytearray) -> bytearray:
    """The one request, with the key, in a buffer the caller zeroes. The Host header names the server as --server-name
    folds it, an IPv6 address in brackets, with the port unless it is 443."""
    name = f"[{a['name']}]" if ":" in a["name"] else a["name"]
    host = name if a["port"] == "443" else f"{name}:{a['port']}"
    head = (f"POST /api/v2/operations/{a['operation']}/event-logs HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
            f"Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {len(BODY)}\r\n"
            "Connection: close\r\nKEY: ").encode("ascii")
    out = bytearray(len(head) + len(key) + 4 + len(BODY))
    at = len(head)
    out[:at] = head
    out[at:at + len(key)] = key
    at += len(key)
    out[at:at + 4] = b"\r\n\r\n"
    out[at + 4:] = BODY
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


def exchange(a: dict[str, str], sent: bytearray, reply: Reply) -> None:
    """Send `sent` to --address and --port alone over TLS, its certificate checked for --server-name before a byte is
    written, and read the one reply within DEADLINE_SECONDS."""
    deadline = time.monotonic() + DEADLINE_SECONDS
    context = tls_context()
    try:
        sock = socket.create_connection((a["address"], int(a["port"])), min(SOCKET_SECONDS, DEADLINE_SECONDS))
    except TimeoutError:
        raise Stop("timeout") from None
    except OSError:
        raise Stop("refused") from None
    try:
        sock.settimeout(max(0.01, min(SOCKET_SECONDS, deadline - time.monotonic())))
        try:
            sock = context.wrap_socket(sock, server_hostname=a["name"])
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


def main(argv: list[str]) -> int:
    held: list[bytearray] = []
    try:
        a = arguments(argv)
        key = read_frame(sys.stdin.buffer.raw)
        held.append(key)
        sent = request(a, key)
        held.append(sent)
        reply = Reply()
        held.append(reply.buffer)
        try:
            exchange(a, sent, reply)
        finally:
            zero(sent)
            zero(key)
        word = word_for(reply.status or 0)
        if word is not None:
            raise Stop(word)
        # Every byte of the body is written, however few one write takes; a write that takes none ends the run fault.
        out = sys.stdout.buffer
        with memoryview(reply.buffer) as view:
            for start, end in reply.body:
                while start < end:
                    wrote = out.write(view[start:end])
                    if not wrote:
                        raise Stop("fault")
                    start += wrote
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
