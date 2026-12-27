#!/usr/local/bin/python
"""Knight's replay tool, run inside the hardened replay image.

One run resends one request a scanner observed, a GET or a HEAD (or, for the
send profile alone, one of STATE_METHODS below), to the one address and port
the gate approved, --sends times (the profile's sends input, 3 by default),
--gap seconds apart, and prints what came back. One request may
also be replayed as several runs of one send each: --ordinal says which of
them this run is, and a run whose ordinal is above 1 waits --gap seconds
before its first send, so the sends stay spaced as one run spaces them. With
--controls 1 the run then waits --gap seconds once more and sends one
control: the same request to --control-path, the finding's path with the
attacked parameter left empty, which the harness builds. The verifier
judges the replies against a fixed table of criteria per scanner rule;
nothing here judges anything.

What it sends is fixed and fully known, so the harness can hash it before the
run: the request line, then exactly these headers in this order and nothing
else, no cookie, and no body unless the run is handed one (below):

    Host: <--host-header>
    User-Agent: knight-replay (authorized security test)
    Accept: */*
    Connection: close

A request with one of the four STATE_METHODS changes state on the target, so a
run sends it once: --sends 1, --ordinal 1 and no control, or the run is
refused. Only the signed send profile names one, and it alone passes --state
(STATE_FLAG), without which a state method is refused. The one exception is
the race profile, which passes --burst (BURST_FLAG) beside
--state: --sends then counts copies of the one request, from BURST_MIN to
BURST_MAX, with ordinal 1 and no control, sent straight to the approved
address over plain http. Every copy's connection is opened first, each copy is
written but for its last byte, and then the last bytes go out together, so a
single-use action on the target can be seen to take more than one (burst). It
also passes --limit (LIMIT_FLAG), the uses the action allows, from 1 to below
the copies, which the tool holds and the race judge reads, and --uses
(USES_FLAG): `none`, or the race row's read of the action's recorded uses as
one compact JSON object, {"member":...,"path":...} with its keys sorted. With
a read, the tool sends a GET of its path, with no body, one second before the
burst and one second after its last reply, and keeps of each reply one whole
number from 0 to 2^31 - 1, the top-level member it names, or null for
anything else: a reply that is not 2xx, a body over 64 KiB or not JSON, a
member missing, a boolean or a fraction, or no reply in USES_SECONDS. When the
read before the burst is null the tool sends no copy and makes no read after
it: every copy's line names USES_UNSENT, with no request hash and both counts
null, and the harness fails the call. Three of the four
(BODY_METHODS) may carry a body, handed over as --body-b64 with its hash in
--body-sha256 and its type in --content-type, the three flags together or not
at all. The value of --body-b64 is `b64:` and then the standard base64 of the
body, so a request with no body is `b64:` alone and no argument is ever empty.
A body is at most BODY_MAX bytes. The encoded length is checked first;
then the text is decoded and must be the one standard base64 spelling of its
bytes; then the bytes are held to the cap and to the hash, all before any
connection. With a body the request carries two more headers after the four
above, Content-Type (one of CONTENT_TYPES) and Content-Length, and then the
body; with an empty body or none it carries neither. A GET or a HEAD takes no
body flag, and no refusal repeats what a body flag held.

The Host header comes from --host-header, which the harness builds from the
approved target name or address, never from the scanner's report. The tool
checks it too: the header's host, without the brackets of an Internet Protocol
version 6 (IPv6) address, must be --target as the gate spells it (lower case,
one trailing dot removed, an address written canonically) or --address, or
the run is refused. The path must be in origin form: exactly one leading
slash, every character printable ASCII (0x21 to 0x7e), and no backslash or #,
so it can never name another host. Anything out of form is refused with exit 2
before any connection. It follows no redirect: a 3xx is printed like any
other reply.

For https it sets Server Name Indication to the host name (none for an
address) and checks the certificate and the name against the bundle --trust
names: https without --trust is refused with exit 2, and no path here turns
the check off. The replay profile runs it through Knight's
egress proxy: --proxy names the proxy, http://127.0.0.1:<port> and nothing
else, and the tool then dials only it. https opens a tunnel with `CONNECT` for
the Host header's host and --port, and the TLS inside is checked against
--trust, which holds the call's own authority, so the proxy's leaf is the one
certificate that verifies. Plain http goes to the proxy in absolute form,
http://<Host header><path>, which the proxy sends on in origin form.

Output is JSON Lines on stdout, one line per send, the control last and
marked `control: true`: `send` (from 1), in a run with a control send `sent`,
the path and query of that line's own request,
`request_sha256` of the request as the target receives it, in origin form,
which is the exact bytes written except for an http request line in absolute
form (null when the request was not written whole), `status`, `headers` as
[name, value] pairs in arrival order,
`body_b64` (at most MAX_BODY bytes) with `body_truncated`, `started`, and
`error` when the send failed. A burst that read the action's uses adds
`uses_before` and `uses_after` to every copy's line, the same two on each.
A watchdog ends each send at its deadline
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
DEADLINE_SECONDS = 20  # one send, however slowly the target answers; the request and active profiles give the container 120, send 60
SOCKET_SECONDS = 10  # one socket operation
MAX_SENDS = 3  # also the highest --ordinal, since one request is at most this many one-send runs
MAX_CONTROLS = 1  # control sends one run may add after its sends
MAX_GAP = 10
MAX_PATH = 1024  # the longest path and query the ZAP parser keeps
# The methods that change state on the target. One run sends such a request once: one send, ordinal 1, no control.
STATE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
BODY_METHODS = STATE_METHODS[:3]  # the three of them that may carry a body
# The flag only the send profile's templates pass; a state-changing method is refused without it, and any other with it.
STATE_FLAG = "--state"
# The flag only the race profile's templates pass: with --state, --sends then counts copies of the one
# request, from BURST_MIN to BURST_MAX, all opened first and released together by their last byte (burst below).
BURST_FLAG = "--burst"
BURST_MIN = 2
BURST_MAX = 10
BURST_STATE = f"{BURST_FLAG} sends copies of a state-changing request, with {STATE_FLAG}, and of no other"
BURST_BOUNDS = f"a burst is from {BURST_MIN} to {BURST_MAX} copies, as --sends gives it, with --ordinal 1 and no control"
BURST_PLAIN = "a burst goes straight to the approved address over plain http, never through --proxy or over https"
# The uses the action allows, which the race profile passes beside --burst so the argument hash an approval signs binds
# it; the tool only holds it from 1 to below the copies, and the race judge reads it.
LIMIT_FLAG = "--limit"
BURST_LIMIT = f"a burst names {LIMIT_FLAG}, the uses the action allows, from 1 to below its --sends copies, and no other run names {LIMIT_FLAG}"
# The read of the action's recorded uses, which the race profile passes beside --burst:
# `none`, or the race row's read as one compact JSON object, {"member":...,"path":...} with its keys sorted, which
# the harness fills from the table so the argument hash an approval signs binds both GETs. The tool sends that GET one
# second before the burst and one second after it, so the burst's second holds the burst alone, and keeps of each reply
# one whole number or null, never a byte more.
USES_FLAG = "--uses"
USES_NONE = "none"
USES_MEMBER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
USES_MAX = 2**31 - 1  # the largest count kept; anything larger is null
USES_BODY_MAX = 64 * 1024  # bytes of one uses reply read; a longer reply is null
USES_SECONDS = 10  # one uses read, however slowly the target answers
USES_GAP_SECONDS = 1.0  # from the read before the burst to its release, and from its last reply to the read after it
# Every copy's error when the read before the burst gave no count, so no copy was sent.
USES_UNSENT = "the read of the action's uses before the burst gave no count, so no copy was sent"
BURST_USES = (f"a burst names {USES_FLAG}, {USES_NONE} or the action's uses read as one compact JSON object of a member and an origin form path, "
              f"and no other run names {USES_FLAG}")
CONTENT_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")
BODY_MAX = 8192  # bytes of one request body
BODY_B64_MAX = 4 * ((BODY_MAX + 2) // 3)  # the length of the base64 of a body at the cap, checked before any decoding
# What --body-b64 begins with, before the base64. The harness never hands a tool an empty argument (profile.fill), so a
# request with no body is this prefix alone.
BODY_PREFIX = "b64:"
BODY_FORM = "--body-b64 must be b64: and then the body in standard base64, in its one spelling"
SHA256 = re.compile(r"[0-9a-f]{64}")
EGRESS_HEADER = "x-knight-egress"  # the header the egress proxy puts on a refusal it answers itself (sandbox/egress/serve.py)
# Origin form: one leading slash and no second, printable ASCII only, no backslash (some servers read it as a slash)
# and no # (a fragment never goes on the wire).
PATH = re.compile(r"/(?!/)[\x21\x22\x24-\x5b\x5d-\x7e]*")
NAME = re.compile(r"(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")
HOST_HEADER = re.compile(r"(\[[0-9a-f:.]+\]|[^:\[\]]+)(?::([1-9][0-9]{0,4}))?")
# Knight's egress proxy, which listens on loopback in the guard's network namespace the tool shares.
PROXY = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{0,4})")
PROXY_HEAD_MAX = 8192  # the most of the proxy's answer to `CONNECT` read before the tunnel is given up
TUNNEL_OPEN = re.compile(rb"HTTP/1\.[01] 200(?: [^\r\n]*)?\r\n")


class Pinned(http.client.HTTPConnection):
    """A connection to one fixed address and port that keeps every byte it writes, so the request can be hashed.

    With `tunnel`, the authority of a `CONNECT`, it asks the proxy at that address for the tunnel before TLS.
    """

    def __init__(self, address: str, port: int, name: str, context: ssl.SSLContext | None, deadline: float,
                 tunnel: str | None = None) -> None:
        super().__init__(address, port, timeout=SOCKET_SECONDS)
        self._address, self._port, self._name, self._tls, self._deadline = address, port, name, context, deadline
        self._tunnel_to = tunnel
        # The raw TCP socket, kept from the moment it exists, so the watchdog can end a slow handshake too.
        self.raw: socket.socket | None = None
        self.written = bytearray()

    def connect(self) -> None:
        wait = max(0.01, min(SOCKET_SECONDS, self._deadline - time.monotonic()))
        self.raw = socket.create_connection((self._address, self._port), wait)
        # The connect wait above is only for the connect; each later read or write gets the full socket timeout,
        # and the watchdog ends the send at its deadline.
        self.raw.settimeout(SOCKET_SECONDS)
        if self._tunnel_to is not None:
            open_tunnel(self.raw, self._tunnel_to)
        # The name is checked against the certificate; an address goes out with no Server Name Indication (SNI) and is checked as an address.
        self.sock = self.raw if self._tls is None else self._tls.wrap_socket(self.raw, server_hostname=self._name)

    def send(self, data: bytes) -> None:
        super().send(data)
        self.written += data


def open_tunnel(sock: socket.socket, authority: str) -> None:
    """Ask the proxy on `sock` for a tunnel to `authority` and read its answer up to the blank line, one byte at a
    time so nothing of the TLS after it is taken; anything but a 200 raises OSError with the proxy's status line."""
    sock.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode("ascii"))
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        if len(head) >= PROXY_HEAD_MAX:
            raise OSError(f"the proxy's answer to CONNECT ran past {PROXY_HEAD_MAX} bytes")
        byte = sock.recv(1)
        if not byte:
            raise OSError("the proxy closed the connection before it answered CONNECT")
        head += byte
    if TUNNEL_OPEN.match(head) is None:
        line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
        code = [x.split(b":", 1)[1].strip().decode("ascii", "replace") for x in head.split(b"\r\n")
                if x.lower().startswith(b"x-knight-egress:")]
        raise OSError(f"the proxy refused the tunnel: {line[:100]}" + (f" ({code[0][:40]})" if code else ""))


def tls_context(trust: str, proxied: bool = False) -> ssl.SSLContext:
    """The certificate and the name checked against the bundle at `trust` alone. Through Knight's egress proxy
    (`proxied`, --proxy given) TLS 1.3, since Knight is both ends of that link; direct to a target TLS 1.2 or later,
    since the target chooses."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3 if proxied else ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=trust)
    if context.verify_mode != ssl.CERT_REQUIRED or not context.check_hostname:
        raise ssl.SSLError("the client context does not check the certificate")
    return context


def send(n: int, a: argparse.Namespace, context: ssl.SSLContext | None, control: bool = False) -> dict:
    """One send, to --path, or to --control-path for the control. Whatever arrived before the deadline is kept: the
    status line, the headers and the body read so far."""
    out: dict = {"send": n, **({"control": True} if control else {}), **({"sent": a.control_path if control else a.path} if a.controls else {}),
                 "request_sha256": None, "status": None, "headers": [], "body_b64": "",
                 "body_truncated": False, "started": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")}
    deadline = time.monotonic() + DEADLINE_SECONDS
    if a.proxy_port is None:
        conn = Pinned(a.address, a.port, a.tls_name, context, deadline)
    else:
        tunnel = f"{a.host}:{a.port}" if a.scheme == "https" else None
        conn = Pinned("127.0.0.1", a.proxy_port, a.tls_name, context, deadline, tunnel)
    # The control send goes to --control-path, every other send to --path. Plain http through the proxy names the
    # target in the request line (absolute form); the proxy sends it on in origin form.
    path = a.control_path if control else a.path
    target = f"http://{a.host_header}{path}" if a.proxy_port is not None and a.scheme == "http" else path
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
        write_request(conn, a, target)
        out["request_sha256"] = hashlib.sha256(origin_form(bytes(conn.written), a, control)).hexdigest()
        resp = conn.getresponse()
        out["status"] = resp.status
        out["headers"] = [[k, v] for k, v in resp.getheaders()]
        refusal = next((v for k, v in out["headers"] if k.lower() == EGRESS_HEADER), None) if a.proxy_port is not None else None
        length = next((v for k, v in out["headers"] if k.lower() == "content-length"), None)
        if refusal is not None and resp.status in (421, 502) and length == "0":
            # The egress proxy answers a refusal it makes itself with a 421 or 502 carrying this header and an empty
            # body (sandbox/egress/serve.py tell). A target reply that merely carries the header, with any other status or a
            # body of its own, is the target's and is kept as the reply, not mislabelled the proxy's refusal.
            # The parent does not trust this header either: it reads the proxy's framed replies.
            out["status"] = None
            out["error"] = f"the egress proxy refused this send: {refusal[:60]}"
        else:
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


def write_request(conn: http.client.HTTPConnection, a: argparse.Namespace, target: str) -> None:
    """Write the one request every send and every copy of a burst writes, through `conn`: the request line, the four
    fixed headers, and the two body headers and the body only when there is a body."""
    conn.putrequest(a.method, target, skip_host=True, skip_accept_encoding=True)
    conn.putheader("Host", a.host_header)
    conn.putheader("User-Agent", USER_AGENT)
    conn.putheader("Accept", "*/*")
    conn.putheader("Connection", "close")
    # The body goes out through the same send as the headers, so the bytes hashed hold it.
    if a.body:
        conn.putheader("Content-Type", a.content_type)
        conn.putheader("Content-Length", str(len(a.body)))
    conn.endheaders(a.body or None)


class Capture(http.client.HTTPConnection):
    """A connection that only keeps what it is asked to write: a burst builds its request here once, by the very calls a
    send makes (write_request), and then writes those bytes on every copy's socket itself."""

    def __init__(self) -> None:
        super().__init__("127.0.0.1", 1)
        self.written = bytearray()

    def send(self, data: bytes) -> None:  # type: ignore[override]
        self.written += data


def unsent(a: argparse.Namespace) -> list[dict]:
    """One record for each of the burst's --sends copies before any goes out: no request hash, no status, no reply."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return [{"send": n, "request_sha256": None, "status": None, "headers": [], "body_b64": "", "body_truncated": False, "started": now}
            for n in range(1, a.sends + 1)]


def burst(a: argparse.Namespace) -> list[dict]:
    """One record per copy of a burst of --sends copies of the request.

    Every connection is opened first. Then each copy is written whole but for its last byte, and only then is the last
    byte written on every connection, one after another in one loop, so the copies reach the target together: the
    HTTP/1.1 last-byte synchronization of a race test, with no thread per copy. A connection that cannot be opened, or
    a copy that cannot be written up to its last byte, ends the burst before the release: every connection is closed
    with no request whole on it, and every copy's record names the error and carries no request hash. Each reply is
    then read as one send's is, the whole burst under one DEADLINE_SECONDS watchdog. A copy's record carries the
    request hash once its last byte is written, so the hash says the request went out whole.
    """
    capture = Capture()
    write_request(capture, a, a.path)
    request = bytes(capture.written)
    sha256 = hashlib.sha256(request).hexdigest()
    records = unsent(a)
    socks: list[socket.socket] = []
    cut = threading.Event()

    def watchdog() -> None:
        cut.set()
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    deadline = time.monotonic() + DEADLINE_SECONDS
    timer = threading.Timer(DEADLINE_SECONDS, watchdog)
    timer.daemon = True
    timer.start()
    try:
        try:
            for _ in range(a.sends):
                sock = socket.create_connection((a.address, a.port), max(0.01, min(SOCKET_SECONDS, deadline - time.monotonic())))
                sock.settimeout(SOCKET_SECONDS)
                socks.append(sock)
            for sock in socks:
                sock.sendall(request[:-1])
        except OSError as exc:
            why = f"the burst was not released, so no copy went out whole: {type(exc).__name__}: {exc}"[:300]
            for record in records:
                record["error"] = why
            return records
        released = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        for record, sock in zip(records, socks, strict=True):
            record["started"] = released
            try:
                sock.sendall(request[-1:])
                record["request_sha256"] = sha256
            except OSError as exc:
                record["error"] = f"{type(exc).__name__}: {exc}"[:300]
        for record, sock in zip(records, socks, strict=True):
            if record["request_sha256"] is not None:
                _read_reply(sock, record, a.method)
            # A reply the watchdog ended is named for the deadline, not for the error the shut socket raised.
            if cut.is_set() and ("error" in record or record["status"] is None):
                record["error"] = f"the reply took longer than the {DEADLINE_SECONDS} second deadline for the burst and was cut off"
    finally:
        timer.cancel()
        for sock in socks:
            sock.close()
    return records


def uses_read(value: str | None) -> dict | None | bool:
    """The uses read --uses names: None for `none`, the read as {"member": ..., "path": ...}, or False for a value that
    is neither, which the caller refuses. The JSON must be its one compact spelling with its keys sorted, so one read has
    one argument and one argument hash, and the path is held to the form --path is."""
    if value == USES_NONE:
        return None
    try:
        read = json.loads(value) if isinstance(value, str) else None
    except (ValueError, RecursionError):
        return False
    if not isinstance(read, dict) or set(read) != {"member", "path"} or json.dumps(read, separators=(",", ":"), sort_keys=True) != value:
        return False
    member, path = read["member"], read["path"]
    if not isinstance(member, str) or not USES_MEMBER.fullmatch(member):
        return False
    if not isinstance(path, str) or len(path) > MAX_PATH or not PATH.fullmatch(path):
        return False
    return read


def uses_value(body: bytes, member: str) -> int | None:
    """The count a uses reply's body gives: its top-level JSON object's `member` when that is a whole number from 0 to
    USES_MAX, else None. A body that is not JSON, nests deeper than the decoder takes, is not an object, or holds a
    boolean, a fraction or a number out of range there is None too: a target's text reaches the verdict as one number
    or as nothing."""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        return None
    found = doc.get(member) if isinstance(doc, dict) else None
    return found if type(found) is int and 0 <= found <= USES_MAX else None


def read_uses(a: argparse.Namespace) -> int | None:
    """One read of the action's recorded uses: a GET of the read's path to the approved address, with the Host header,
    User-Agent and Accept every send writes and `Connection: close`, and no body. A 2xx reply whose body is at most
    USES_BODY_MAX bytes gives uses_value; any other reply, an error, or a reply still arriving after USES_SECONDS is
    None. It raises nothing; a None before the burst sends no copy (main)."""
    read = a.uses_read
    request = (f"GET {read['path']} HTTP/1.1\r\nHost: {a.host_header}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
               "Connection: close\r\n\r\n").encode("ascii")
    socks: list[socket.socket] = []
    cut = threading.Event()

    def watchdog() -> None:
        cut.set()
        for sock in socks:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    deadline = time.monotonic() + USES_SECONDS
    timer = threading.Timer(USES_SECONDS, watchdog)
    timer.daemon = True
    timer.start()
    data = bytearray()
    try:
        sock = socket.create_connection((a.address, a.port), max(0.01, min(SOCKET_SECONDS, deadline - time.monotonic())))
        socks.append(sock)
        # The watchdog sets `cut` before it shuts what `socks` holds, so a connect that finished as it fired is
        # either shut by it or stopped here: no read outlives USES_SECONDS.
        if cut.is_set():
            return None
        sock.settimeout(SOCKET_SECONDS)
        sock.sendall(request)
        resp = http.client.HTTPResponse(sock, method="GET")
        resp.begin()
        if not 200 <= resp.status <= 299:
            return None
        while chunk := resp.read1(65536):
            data += chunk
            if len(data) > USES_BODY_MAX:
                return None
    except (OSError, http.client.HTTPException, ValueError):
        return None
    finally:
        timer.cancel()
        for sock in socks:
            sock.close()
    return None if cut.is_set() else uses_value(bytes(data), read["member"])


def _read_reply(sock: socket.socket, record: dict, method: str) -> None:
    """Read one copy's reply into `record`, as send reads one: the status, the headers in arrival order and at most
    MAX_BODY bytes of the body, whatever arrived before an error is kept."""
    data = bytearray()
    try:
        resp = http.client.HTTPResponse(sock, method=method)
        resp.begin()
        record["status"] = resp.status
        record["headers"] = [[k, v] for k, v in resp.getheaders()]
        while chunk := resp.read1(65536):
            data += chunk
            if len(data) > MAX_BODY:
                record["body_truncated"] = True
                break
    except (OSError, http.client.HTTPException, ValueError) as exc:
        record["error"] = f"{type(exc).__name__}: {exc}"[:300]
    record["body_b64"] = base64.b64encode(bytes(data[:MAX_BODY])).decode("ascii")


def origin_form(written: bytes, a: argparse.Namespace, control: bool = False) -> bytes:
    """The request as the target receives it: `written` with an absolute-form request line put back in origin form,
    as the proxy sends it on. The control send names --control-path, every other send --path."""
    line, sep, rest = written.partition(b"\r\n")
    path = a.control_path if control else a.path
    absolute = f"{a.method} http://{a.host_header}{path} HTTP/1.1".encode("ascii")
    if line != absolute:
        return written
    return f"{a.method} {path} HTTP/1.1".encode("ascii") + sep + rest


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


def body(ap: argparse.ArgumentParser, a: argparse.Namespace) -> bytes:
    """The request body the three body flags name, checked before any connection; b"" for a request with none.

    The flags come together or not at all. The encoded length is checked before anything is decoded, the text must be
    the one standard base64 spelling of its bytes, and the bytes must be at most BODY_MAX long and have the pinned hash.
    A GET or a HEAD takes no body flag, and a DELETE takes them only with an empty body. Every refusal is in fixed
    words: none repeats a flag's value.
    """
    given = [value is not None for value in (a.body_b64, a.body_sha256, a.content_type)]
    if not any(given):
        return b""
    if not all(given):
        ap.error("--body-b64, --body-sha256 and --content-type are given together or not at all")
    if a.method not in STATE_METHODS:
        ap.error("--method GET or HEAD takes no body flag")
    if a.content_type not in CONTENT_TYPES:
        ap.error("--content-type must be one of " + ", ".join(CONTENT_TYPES))
    if SHA256.fullmatch(a.body_sha256) is None:
        ap.error("--body-sha256 must be 64 lower-case hex digits")
    if not a.body_b64.startswith(BODY_PREFIX):
        ap.error(BODY_FORM)
    text = a.body_b64[len(BODY_PREFIX):]
    if len(text) > BODY_B64_MAX:
        ap.error(f"--body-b64 is longer than a body of {BODY_MAX} bytes encodes to")
    try:
        data = base64.b64decode(text, validate=True)
    except ValueError:
        data = None
    # A decoder may take more than one text for the same bytes; only the text the encoder writes for them is taken.
    if data is None or base64.b64encode(data).decode("ascii") != text:
        ap.error(BODY_FORM)
    if len(data) > BODY_MAX:
        ap.error(f"--body-b64 decodes to more than {BODY_MAX} bytes")
    if hashlib.sha256(data).hexdigest() != a.body_sha256:
        ap.error("--body-b64 does not hash to --body-sha256")
    if data and a.method not in BODY_METHODS:
        ap.error("--method DELETE takes no body")
    return data


def arguments(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="replay.py")
    ap.add_argument("--address", required=True)
    ap.add_argument("--host-header", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--scheme", required=True, choices=("http", "https"))
    ap.add_argument("--port", required=True, type=int)
    ap.add_argument("--method", required=True, choices=("GET", "HEAD", *STATE_METHODS))
    ap.add_argument("--path", required=True)
    ap.add_argument("--sends", required=True, type=int)
    ap.add_argument("--gap", required=True, type=float)
    ap.add_argument("--ordinal", type=int, default=1)
    ap.add_argument("--controls", type=int, default=0)
    ap.add_argument("--control-path")
    ap.add_argument("--proxy", help="Knight's egress proxy, http://127.0.0.1:<port>; the tool then dials it alone")
    ap.add_argument("--trust", help="the certificate bundle https checks the certificate and the name against")
    # The three body flags take any text and are checked by hand below, so a refusal never repeats what one held.
    ap.add_argument("--body-b64", help="b64: and then the request body in standard base64; b64: alone for a request with no body")
    ap.add_argument("--body-sha256", help="the SHA-256 the decoded body must have, 64 lower-case hex digits")
    ap.add_argument("--content-type", help="the body's Content-Type, one of " + ", ".join(CONTENT_TYPES))
    ap.add_argument(STATE_FLAG, action="store_true", help="given by the send and race profiles alone, with a state-changing method and no other")
    ap.add_argument(BURST_FLAG, action="store_true", help="given by the race profile alone: --sends copies of the request, released together")
    ap.add_argument(LIMIT_FLAG, type=int, help="given by the race profile alone, beside --burst: the uses the action allows, below --sends")
    ap.add_argument(USES_FLAG, help="given by the race profile alone, beside --burst: none, or the action's uses read as JSON")
    a = ap.parse_args(argv)
    # The image holds the verify profiles to GET and HEAD itself: their templates never pass STATE_FLAG.
    if (a.method in STATE_METHODS) != a.state:
        ap.error(f"a state-changing method is sent with {STATE_FLAG}, which only the send profile passes, and {STATE_FLAG} with no other method")
    if a.burst and not a.state:
        ap.error(BURST_STATE)
    a.body = body(ap, a)
    a.uses_read = None
    if a.burst:
        if not BURST_MIN <= a.sends <= BURST_MAX or (a.ordinal, a.controls) != (1, 0) or a.control_path is not None:
            ap.error(BURST_BOUNDS)
        if a.proxy is not None or a.scheme != "http":
            ap.error(BURST_PLAIN)
        if a.limit is None or not 1 <= a.limit < a.sends:
            ap.error(BURST_LIMIT)
        a.uses_read = uses_read(a.uses)
        if a.uses_read is False:
            ap.error(BURST_USES)
    elif a.limit is not None:
        ap.error(BURST_LIMIT)
    elif a.uses is not None:
        ap.error(BURST_USES)
    elif a.method in STATE_METHODS and (a.sends, a.ordinal, a.controls) != (1, 1, 0):
        ap.error("a state-changing method is sent once: --sends 1, --ordinal 1 and no control")
    a.proxy_port = None
    if a.proxy is not None:
        found = PROXY.fullmatch(a.proxy)
        if found is None or not 1 <= int(found.group(1)) <= 65535:
            ap.error("--proxy must be http://127.0.0.1:<port>, a port from 1 to 65535")
        a.proxy_port = int(found.group(1))
    if a.scheme == "https" and not a.trust:
        ap.error("https needs --trust, the bundle the certificate is checked against")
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
    if not a.burst and not 1 <= a.sends <= MAX_SENDS:
        ap.error(f"--sends must be from 1 to {MAX_SENDS}")
    if not 0 <= a.gap <= MAX_GAP:
        ap.error(f"--gap must be from 0 to {MAX_GAP} seconds")
    if not 1 <= a.ordinal <= MAX_SENDS:
        ap.error(f"--ordinal must be from 1 to {MAX_SENDS}")
    if not 0 <= a.controls <= MAX_CONTROLS:
        ap.error(f"--controls must be from 0 to {MAX_CONTROLS}")
    # A control path comes only with a control send, and is held to the form --path is.
    if (a.controls > 0) != (a.control_path is not None):
        ap.error("--control-path is given with --controls 1, and only then")
    if a.control_path is not None and (len(a.control_path) > MAX_PATH or not PATH.fullmatch(a.control_path)):
        ap.error("--control-path must be in origin form: one leading slash, printable ASCII, no backslash and no #")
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
    # The tunnel's host as the Host header writes it, and the name the certificate must hold: the SNI, or the address.
    a.host, a.tls_name = host, a.sni or bare
    return a


def main(argv: list[str]) -> int:
    a = arguments(argv)
    try:
        context = tls_context(a.trust, proxied=a.proxy_port is not None) if a.scheme == "https" else None
    except (OSError, ssl.SSLError) as exc:
        print(f"replay.py: cannot load the --trust bundle: {type(exc).__name__}", file=sys.stderr)
        return 2
    if a.burst:
        # The action's recorded uses, read one second before the burst and one second after its last reply, and set on
        # every copy's line (a burst named --uses none reads nothing and its lines carry neither field).
        before = read_uses(a) if a.uses_read is not None else None
        if a.uses_read is not None and before is None:
            # With no count before it the verdict could only be inconclusive, and the burst would still spend the action,
            # so no copy is sent and nothing more is read: every line names USES_UNSENT.
            # The harness fails the call on these lines (run.burst_unsent).
            for record in unsent(a):
                print(json.dumps({**record, "error": USES_UNSENT, "uses_before": None, "uses_after": None}), flush=True)
            return 0
        if a.uses_read is not None:
            time.sleep(USES_GAP_SECONDS)
        records = burst(a)
        if a.uses_read is not None:
            time.sleep(USES_GAP_SECONDS)
            after = read_uses(a)
            for record in records:
                record["uses_before"], record["uses_after"] = before, after
        for record in records:
            print(json.dumps(record), flush=True)
        return 0
    for n in range(1, a.sends + 1):
        # A later run of a request split into one-send runs waits the gap before its first send too.
        if n > 1 or a.ordinal > 1:
            time.sleep(a.gap)
        print(json.dumps(send(n, a, context)), flush=True)
    # The control goes last, one gap after the last send, numbered after the sends.
    for n in range(a.sends + 1, a.sends + a.controls + 1):
        time.sleep(a.gap)
        print(json.dumps(send(n, a, context, control=True)), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
