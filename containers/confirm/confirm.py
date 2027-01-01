#!/usr/local/bin/python
"""Knight's confirm tool, run inside the hardened confirm image.

One run makes one attempt with one value a second tier call sealed into its slot, against the one system the signed
scope's obtain.systems entry names for the value's label, and sends one request:

    bearer   GET <path> with Authorization: Bearer <value>, at the one address and port the gate approved

Every argument is checked before anything else: the operation, then each flag once and in form, the address in its
canonical form, the scheme, the port, the Host header (a lower-case name or an address, with the port when it is not the
scheme's own, which must be --port), the path in the form obtain.systems paths take, the label in the scope's form, the form, one word
of the scope's closed set, and the seal the value came from, which the tool checks and does not use. Only then is the value read, as one frame on the tool's standard input in the form
toolkey and broker write it (a 4-byte big-endian length, then that many bytes of the value, and nothing after it),
from the raw file under standard input's buffer, so no buffered reader keeps a copy. The value is one bearer token of
the RFC 6750 form, at most MAX_VALUE bytes; any other frame is refused in fixed words before any connection. The value
never reaches an argument, an environment variable, a file, a log line or the output: it is copied once into the one
request's buffer, which is zeroed once it is sent, and the value's own buffer is zeroed when the run ends, on every
path.

The process turns its core dumps and its own dumpable flag off before it reads the value (harden), so a crash leaves no
dump of it. Under https the connection is made secure first, TLS 1.2 or later: the certificate is checked against BUNDLE
alone and for the name in the Host header, and the value is written only once both hold. A handshake the far end
answered that fails ends the run as tls_failed, with no byte of the value sent. The copies of the request the TLS library
makes as it encrypts cannot be zeroed here; they end with the process.

The request goes on one new connection: the request line, then Host, User-Agent, Accept, Authorization and
Connection: close, in that order, and nothing else. No cookie is sent and none is kept, no redirect is followed and no
Location is read, nothing is retried and no second request is sent. The reply is read within a deadline, however
slowly the far end answers: its status line and headers up to MAX_HEAD bytes, then its body by its framing up to
MAX_REPLY bytes. An interim reply, 100 Continue or 103 Early Hints, is passed over, up to MAX_INTERIM of them, and the
final reply after it is the one read; 101 is a final reply, which the tool does not follow. No byte of the body is
kept: only its SHA-256 and its length in bytes, and whether it was read whole.

The result is one of six closed words, not_sent from the tool itself, tls_failed from the handshake and the others from the reply's status code alone:

    accepted   a 2xx: the system that answered let the value in
    refused    401 or 403: that system did not take it
    no_answer  no final status line: the connection failed, was reset, timed out, or the reply was no HTTP; the value may
               have been sent, as when a far end that checks the client's certificate says no after the handshake
    tls_failed the far end answered the handshake and it did not hold, a certificate the bundle does not vouch for or
               one for another name among the reasons; the value was not sent
    not_sent   the tool could not turn off its dumps or load its trust list, so it read no value and made no connection
    other      any other status, a redirect among them, with its code

None of them says the value is real. Output is one JSON line on stdout: the tool's name, the operation, the result
word, the status code for other alone, for every result but no_answer, tls_failed and not_sent the body's SHA-256, its length and whether
it was read whole, and last the run's nonce, 32 random bytes in lower-case hexadecimal made before anything else, new
each run, so the chain's hash of the line is no function of the far end's reply alone and cannot be tested against
guesses of it. Never the value, a header or a byte the far end sent. A refused argument
list or frame exits 2 in fixed words that quote nothing given; a fault of the run itself, or no randomness for
the nonce, exits 1 and names its type only; every result exits 0.

Standard library only, so nothing is installed in the image.
"""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import secrets
import re
import resource
import socket
import ssl
import sys
import time
from typing import Any, NamedTuple, cast

USER_AGENT = "knight-confirm (authorized security test)"
OPS = ("bearer",)
FLAGS = ("host", "scheme", "host-header", "port", "path", "label", "form", "seal")
# The schemes of the scope's obtain.systems entries (scope.OBTAIN_SCHEMES) and the port each takes when a Host header names none.
DEFAULT_PORT = {"http": "80", "https": "443"}
# The trust list an https request checks the far end's certificate against, and the only one: Mozilla's bundle,
# config/authorization/cacert.pem byte for byte, which the image copies here and checks at build (the Dockerfile,
# scripts/check_repo.py check_tool_trust). On the lab network alone the harness mounts the lab's bundle in its place
# (run._lab_bundle). No flag, input or setting names another.
BUNDLE = "/opt/knight/cacert.pem"
# prctl's PR_SET_DUMPABLE, as containers/signin/signin.py sets it.
PR_SET_DUMPABLE = 4
DEADLINE_SECONDS = 20  # the one request, however slowly the far end answers; the profile gives the container 60
SOCKET_SECONDS = 10  # one socket operation, and never past the deadline
# The reply's head and body caps, as containers/mcp-call/mcp_call.py holds them; parse.CONFIRM_BODY_MAX is this MAX_REPLY.
MAX_HEAD = 16 * 1024
MAX_HEADERS = 64
# The interim replies (100 Continue, 103 Early Hints) passed over before the final one; past this many, none answered.
MAX_INTERIM = 8
MAX_REPLY = 1024 * 1024
CHUNK = 64 * 1024
STATUS_LINE = re.compile(rb"HTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?")
HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*([^\r\n]*?)[ \t]*")
LENGTH = re.compile(r"[0-9]{1,15}")
CHUNK_SIZE = re.compile(rb"[0-9A-Fa-f]{1,8}")
MAX_CHUNK_LINE = 256
# A bearer token of the RFC 6750 form, and its cap, as containers/mcp-call/mcp_call.py holds them; the frame's header length.
VALUE = re.compile(rb"[A-Za-z0-9._~+/-]+=*")
MAX_VALUE = 4096
FRAME_HEADER = 4
PORT = re.compile(r"[1-9][0-9]{0,4}")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?")
# The path form the scope schema holds an obtain.systems path to: no query, fragment, percent sign, empty segment or
# segment of dots alone, at most MAX_PATH characters.
PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
MAX_PATH = 256
# The label and the form of the scope's obtain.secrets entry (scope.OBTAIN_LABEL, OBTAIN_LABEL_MAX and OBTAIN_FORMS).
LABEL = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
MAX_LABEL = 56
# Which seal the value came from, for the signature alone: the SHA-256 of its audit chain entry, or of-plan. Nothing here reads it further.
SEAL = re.compile(r"[0-9a-f]{64}|of-plan")
FORMS = ("jwt", "aws_access_key_id", "github_token", "slack_token")
RESULTS = ("accepted", "refused", "no_answer", "other", "tls_failed", "not_sent")
REFUSED_STATUSES = (401, 403)
# The run's nonce, the line's last key: NONCE_BYTES random bytes in lower-case hexadecimal (the module docstring).
NONCE_BYTES = 32

SHAPE = ("the image takes bearer, then --host, --scheme, --host-header, --port, --path, --label, --form and --seal, each once, "
         "and nothing else")
ADDRESS_WORDS = "the host must be an IP address in its canonical form, with no zone"
SCHEME_WORDS = "the scheme must be http or https"
PORT_WORDS = "the port must be a whole number from 1 to 65535"
HOST_HEADER_WORDS = ("the Host header must be a lower-case DNS name or an IP address, with the port only when it is "
                     "not the scheme's own, and then the port must be --port")
PATH_WORDS = f"the path must be a system path of at most {MAX_PATH} characters"
LABEL_WORDS = f"the label must be an obtain label of at most {MAX_LABEL} characters"
SEAL_WORDS = "the seal must be 64 lower-case hexadecimal characters, or of-plan"
FORM_WORDS = "the form must be one of " + ", ".join(FORMS)
FRAME_WORDS = ("the value must come as one frame on standard input: a 4-byte big-endian length from 1 to "
               f"{MAX_VALUE}, then that many bytes of one bearer token, and nothing after it")
REFUSALS = (SHAPE, ADDRESS_WORDS, SCHEME_WORDS, PORT_WORDS, HOST_HEADER_WORDS, PATH_WORDS, LABEL_WORDS, FORM_WORDS, SEAL_WORDS, FRAME_WORDS)
REFUSED = "confirm: refused: "
FAILED = "confirm: failed: "

_clock = time.monotonic


class Refused(Exception):
    """An argument list or a frame the image does not take; its message is one of REFUSALS."""


class Target(NamedTuple):
    op: str
    host: str
    scheme: str
    name: str
    host_header: str
    port: int
    path: str
    label: str
    form: str


def arguments(argv: list[str]) -> Target:
    """The operation and its flags, each named once and each in form, or Refused in fixed words."""
    if not argv or argv[0] not in OPS or len(argv) != 1 + 2 * len(FLAGS):
        raise Refused(SHAPE)
    given: dict[str, str] = {}
    for flag, value in zip(argv[1::2], argv[2::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in FLAGS or name in given:
            raise Refused(SHAPE)
        given[name] = value
    host = given["host"]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise Refused(ADDRESS_WORDS) from None
    if "%" in host or str(address) != host:
        raise Refused(ADDRESS_WORDS)
    if given["scheme"] not in DEFAULT_PORT:
        raise Refused(SCHEME_WORDS)
    if not PORT.fullmatch(given["port"]) or int(given["port"]) > 65535:
        raise Refused(PORT_WORDS)
    header = HOST_HEADER.fullmatch(given["host-header"])
    if header is None or not (header.group(1).startswith("[") or NAME.fullmatch(header.group(1))):
        raise Refused(HOST_HEADER_WORDS)
    # The harness writes the port only when it is not the scheme's own (findings.host_header), so the header and --port agree.
    if (header.group(2) or DEFAULT_PORT[given["scheme"]]) != given["port"]:
        raise Refused(HOST_HEADER_WORDS)
    path = given["path"]
    if len(path) > MAX_PATH or not PATH.fullmatch(path):
        raise Refused(PATH_WORDS)
    if len(given["label"]) > MAX_LABEL or not LABEL.fullmatch(given["label"]):
        raise Refused(LABEL_WORDS)
    if given["form"] not in FORMS:
        raise Refused(FORM_WORDS)
    if not SEAL.fullmatch(given["seal"]):
        raise Refused(SEAL_WORDS)
    return Target(argv[0], host, given["scheme"], header.group(1).strip("[]"), given["host-header"], int(given["port"]), path, given["label"], given["form"])


def harden() -> None:
    """No core dump, and no dumpable process: the kernel writes no dump of one, piped to a collector or not. Raises when
    either cannot be set, which ends the run as not_sent before the value is read. The image is Linux; elsewhere, where
    only Knight's own tests run this file, there is no such flag and the core limit alone is set."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.platform != "linux":
        return
    prctl = getattr(ctypes.CDLL(None, use_errno=True), "prctl", None)
    if prctl is None or prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError("prctl(PR_SET_DUMPABLE) failed")


def tls_context() -> ssl.SSLContext:
    """The context of an https request: BUNDLE alone as its trust list, never the machine's store or a setting, TLS 1.2
    or later, and the certificate and the name checked, as PROTOCOL_TLS_CLIENT sets them and nothing here unsets. An
    unreadable BUNDLE raises, and the run ends as not_sent."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    return context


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


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def read_value(stream: Any) -> bytearray:
    """The value of one frame read from the binary `stream`, in a buffer the caller zeroes. Raises Refused in
    FRAME_WORDS for an empty or short header, a length of 0 or past MAX_VALUE (refused before any value byte is read),
    fewer value bytes than the length, any byte after them, or a value that is not one bearer token of the RFC 6750
    form. Every byte read past the header is zeroed before the refusal."""
    header = bytearray(FRAME_HEADER)
    if _fill(stream, header) != FRAME_HEADER:
        raise Refused(FRAME_WORDS)
    length = int.from_bytes(header, "big")
    if not 0 < length <= MAX_VALUE:
        raise Refused(FRAME_WORDS)
    value, after = bytearray(length), bytearray(1)
    try:
        if _fill(stream, value) != length or _fill(stream, after) or VALUE.fullmatch(value) is None:
            raise Refused(FRAME_WORDS)
    except BaseException:
        zero(value)
        raise
    finally:
        zero(after)
    return value


def _joined(parts: list[bytes | bytearray]) -> bytearray:
    """`parts` copied into one buffer made at their total size, so the buffer is never resized and the value among the
    parts is copied once, into memory the caller zeroes."""
    out = bytearray(sum(len(part) for part in parts))
    at = 0
    for part in parts:
        out[at:at + len(part)] = part
        at += len(part)
    return out


def request_head(target: Target) -> tuple[bytes, bytes]:
    """The request's fixed bytes before the value and after it: the request line, Host, User-Agent and Accept, then
    the Authorization header's name, and after the value the Connection header and the blank line."""
    before = "\r\n".join([f"GET {target.path} HTTP/1.1", f"Host: {target.host_header}", f"User-Agent: {USER_AGENT}",
                          "Accept: */*", "Authorization: Bearer "]).encode("ascii")
    return before, b"\r\nConnection: close\r\n\r\n"


def _ready(sock: socket.socket, deadline: float) -> bool:
    """Set the socket's timeout for its next operation; False once the request's deadline has passed."""
    left = deadline - _clock()
    if left <= 0:
        return False
    sock.settimeout(min(SOCKET_SECONDS, left))
    return True


def _head(raw: bytes) -> tuple[int, dict[str, list[str]]] | None:
    """The status code and headers of a reply head, or None for one that is no HTTP."""
    lines = raw.split(b"\r\n")
    status = STATUS_LINE.fullmatch(lines[0])
    if status is None or len(lines) - 1 > MAX_HEADERS:
        return None
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        field = HEADER.fullmatch(line)
        if field is None:
            return None
        headers.setdefault(field.group(1).decode("ascii").lower(), []).append(field.group(2).decode("latin-1"))
    return int(status.group(1)), headers


def _framing(status: int, headers: dict[str, list[str]]) -> int | str | None:
    """The body's length, "chunked", or None to read to the close; 0 for an interim reply, whose head alone is read,
    and for one that carries no body. Raises ValueError on framing HTTP does not allow."""
    if status < 200 or status in (204, 304):
        return 0
    coding, length = headers.get("transfer-encoding"), headers.get("content-length")
    if coding is not None:
        if length is not None or len(coding) != 1 or coding[0].lower() != "chunked":
            raise ValueError("a transfer coding other than chunked alone")
        return "chunked"
    if length is not None:
        if len(length) != 1 or LENGTH.fullmatch(length[0]) is None:
            raise ValueError("a content length that is not one whole number")
        return int(length[0])
    return None


def _dechunk(data: bytes) -> tuple[bytes, bool] | None:
    """A chunked body's bytes so far and whether its last chunk was read; None when the chunk framing is broken."""
    out = bytearray()
    pos = 0
    while True:
        end = data.find(b"\r\n", pos)
        if end < 0:
            return (bytes(out), False) if len(data) - pos <= MAX_CHUNK_LINE else None
        size_text = data[pos:end].split(b";", 1)[0].strip()
        if CHUNK_SIZE.fullmatch(size_text) is None:
            return None
        size = int(size_text, 16)
        if size == 0:
            return bytes(out), True
        start = end + 2
        if len(data) < start + size + 2:
            return bytes(out), False
        if data[start + size:start + size + 2] != b"\r\n":
            return None
        out += data[start:start + size]
        pos = start + size + 2


def _body(raw: bytes, framing: int | str | None, ended: bool) -> tuple[bytes, bool]:
    """The body of a reply whose bytes after its head are `raw`, by its framing, and whether it was read whole: a
    Content-Length body when all of it came, a chunked one when its last chunk came, one read to the close when the far
    end closed (`ended`) before the cap. Chunk framing that is broken gives the bytes before it, not whole."""
    if isinstance(framing, int):
        body, whole = raw[:framing], len(raw) >= framing
    elif framing == "chunked":
        chunks = _dechunk(raw)
        body, whole = (b"", False) if chunks is None else chunks
    else:
        body, whole = raw, ended
    # Nothing past the cap is kept, and a body cut there is not whole.
    return (body, whole) if len(body) <= MAX_REPLY else (body[:MAX_REPLY], False)


class Reply(NamedTuple):
    status: int | None
    body: bytes
    whole: bool
    tls_failed: bool = False


def _read(sock: socket.socket, deadline: float) -> Reply:
    """The reply on a connected socket, within the deadline and the caps: its status, or None when no status line of a
    final reply came back, and its body by its framing. An interim reply's head (1xx but 101) is passed over, up to
    MAX_INTERIM of them, so the final reply decides. Nothing past MAX_HEAD bytes of a head or MAX_REPLY bytes of body is
    read."""
    received = bytearray()
    status: int | None = None
    framing: int | str | None = None
    start, ended, interim = -1, False, 0
    while True:
        if start >= 0 and (framing == 0 or (isinstance(framing, int) and len(received) - start >= framing)
                           or len(received) - start > MAX_REPLY):
            break
        if start >= 0 and framing == "chunked" and received.endswith(b"\r\n\r\n"):
            chunks = _dechunk(bytes(received[start:]))
            if chunks is None or chunks[1]:
                break
        if not _ready(sock, deadline):
            break
        try:
            data = sock.recv(CHUNK)
        except OSError:
            break
        if not data:
            ended = True
            break
        received += data
        while start < 0:
            end = received.find(b"\r\n\r\n")
            if end < 0:
                if len(received) > MAX_HEAD + 3:
                    return Reply(None, b"", False)
                break
            parsed = _head(bytes(received[:end])) if end <= MAX_HEAD else None
            if parsed is None:
                return Reply(None, b"", False)
            code, headers = parsed
            if 100 <= code <= 199 and code != 101:
                # An interim reply, 100 Continue or 103 Early Hints: its head is passed over and the final reply after
                # it decides. Past MAX_INTERIM of them no final reply is read, so the far end answered nothing.
                interim += 1
                if interim > MAX_INTERIM:
                    return Reply(None, b"", False)
                del received[:end + 4]
                continue
            status, start = code, end + 4
            try:
                framing = _framing(status, headers)
            except ValueError:
                # A body whose framing HTTP does not allow is not read: its status stands and nothing past the head.
                return Reply(status, b"", False)
    if status is None:
        return Reply(None, b"", False)
    body, whole = _body(bytes(received[start:]), framing, ended)
    return Reply(status, body, whole and (status >= 200))


def attempt(target: Target, value: bytearray, context: ssl.SSLContext | None) -> Reply:
    """The one request, with `value` as its bearer token, on one new connection to the one address and port, and the
    reply read within the deadline. Under https, with `context`, the handshake comes first, for the target's name and against BUNDLE, and
    a far end that answered it and did not pass gives tls_failed before the value is written. The request's buffer is
    zeroed once it is sent or the send fails."""
    before, after = request_head(target)
    request = _joined([before, value, after])
    deadline = _clock() + DEADLINE_SECONDS
    family = socket.AF_INET6 if ipaddress.ip_address(target.host).version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        try:
            if not _ready(sock, deadline):
                return Reply(None, b"", False)
            sock.connect((target.host, target.port))
        except OSError:
            # A connection that failed or timed out answers nothing.
            return Reply(None, b"", False)
        if context is not None:
            if not _ready(sock, deadline):
                return Reply(None, b"", False)
            try:
                # An end of the stream with no close of the TLS layer raises, so a body cut there is never read as whole.
                sock = context.wrap_socket(sock, server_hostname=target.name, suppress_ragged_eofs=False)
            except ssl.SSLEOFError:
                # It closed the connection and answered nothing, as a reset does.
                return Reply(None, b"", False)
            except (ssl.SSLError, ssl.CertificateError):
                return Reply(None, b"", False, tls_failed=True)
            except OSError:
                return Reply(None, b"", False)
            if sock.version() is None:
                # Python hands back a socket with no secure layer when the far end has reset it and that error was already
                # taken. Nothing is written on one.
                return Reply(None, b"", False)
        try:
            if not _ready(sock, deadline):
                return Reply(None, b"", False)
            sock.sendall(request)
        except TimeoutError:
            return Reply(None, b"", False)
        except OSError:
            # A far end may answer and close before it reads the whole request, so its reply is still read.
            pass
        finally:
            zero(request)
        return _read(sock, deadline)
    finally:
        zero(request)
        sock.close()


def result_word(status: int | None) -> str:
    """The closed word of a status code (RESULTS): accepted for a 2xx, refused for 401 or 403, no_answer for no status,
    other for any other."""
    if status is None:
        return "no_answer"
    if 200 <= status <= 299:
        return "accepted"
    return "refused" if status in REFUSED_STATUSES else "other"


def line(target: Target, reply: Reply | None, nonce: str) -> dict[str, Any]:
    """The one output object: closed words, the status code for other alone, the body's SHA-256, length and wholeness
    for every result but no_answer, tls_failed and not_sent, and the run's `nonce` last. No byte the far end sent and no part of
    the value. With no `reply`, a run that made no connection, the word is not_sent."""
    if reply is None:
        reply, word = Reply(None, b"", False), "not_sent"
    else:
        word = "tls_failed" if reply.tls_failed else result_word(reply.status)
    answered = word not in ("no_answer", "tls_failed", "not_sent")
    return {"tool": "confirm", "op": target.op, "result": word, "http_status": reply.status if word == "other" else None,
            "body_sha256": hashlib.sha256(reply.body).hexdigest() if answered else None,
            "body_bytes": len(reply.body) if answered else None, "body_whole": reply.whole if answered else None,
            "nonce": nonce}


def emit(record: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main(argv: list[str]) -> int:
    # The nonce first, before anything is read or sent: a system with no randomness for it is a fault, and nothing runs.
    try:
        nonce = secrets.token_hex(NONCE_BYTES)
    except Exception as exc:
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    try:
        target = arguments(argv)
    except Refused as refused:
        sys.stderr.write(f"{REFUSED}{refused}\n")
        return 2
    # Before the value is read: no dump of it, and under https the trust list its connection is checked against. A run that
    # cannot have either reads no value and connects to nothing, and says so as a result, since the label's one try is used up.
    try:
        harden()
        context = tls_context() if target.scheme == "https" else None
    except Exception:
        emit(line(target, None, nonce))
        return 0
    # The frame is read after every argument is checked and before any connection, from the raw file under standard
    # input's buffer: a buffered reader would copy the value into a buffer of its own that is never zeroed.
    try:
        # The buffer's own type does not name its raw file, which a buffered reader always has.
        value = read_value(cast(Any, sys.stdin.buffer).raw)
    except Refused as refused:
        sys.stderr.write(f"{REFUSED}{refused}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    try:
        emit(line(target, attempt(target, value, context), nonce))
    except Exception as exc:
        # A fault prints its type only, never a message a reply could have filled.
        sys.stderr.write(FAILED + type(exc).__name__ + "\n")
        return 1
    finally:
        zero(value)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
