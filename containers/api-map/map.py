#!/usr/local/bin/python
"""Knight's static API mapper, run inside the api-map image: the endpoint paths an application's own scripts name.

It GETs each script path Knight's harness listed (--scripts), and only those: paths of one origin that a crawl the
audit chain vouches for found in a page's script tags. The connection goes to the address the gate approved, on one
port, with the in-scope name sent as the Host header. No cookie, no Authorization header and no other credential is
sent, a redirect is recorded and never followed, and nothing but GET is ever sent. The egress guard drops traffic to
any other address anyway.

Each body is read through a cap (MAX_BODY, 1 MiB), asking for no compression. A script past the cap is refused before
the scan: its record keeps its status and the digest and size of the bytes read, with `truncated: true`, and a line on
stderr names the refusal (PAST_CAP). The scan keeps every literal it finds until it returns, so a body of empty
literals costs it about 116 bytes of memory for each of its bytes, and the cap holds that within the profile's 256m. A
read that broke before the body's end is kept and scanned as far as it came, with `truncated: true` too.

The text of a body within the cap is read by a tokenizer, `endpoints`: one pass over the characters that finds string
and template literals, skips comments, and keeps a literal only when it is a path of the origin: one that
starts with a single slash, or an absolute URL whose scheme, name and port are the origin's. A query or fragment is cut
off, and a variable segment (a template's `${...}`, a `{name}` or a `:name` segment) is written `{}`. The method word is
taken when it sits in the same call: fetch with no options is GET, a fetch whose options give a literal method takes
it, an `open` takes the literal method before the path, and a wrapper call named get, head, post, put, patch or delete
takes its name. Otherwise the method is null. The script is never evaluated, run or imported: the tokenizer only reads
characters, so a script cannot make it do anything but find or miss a path.

Output is JSON Lines on stdout: one script record per listed path, then that script's endpoint records, then one
summary record. Each script keeps at most MAX_PER_SCRIPT endpoints and the run MAX_ENDPOINTS, each path at most
MAX_PATH characters; Knight's parser (api_map_v1) reads the whole output as untrusted and checks every value again.
Logs go to stderr only.

The run keeps its own deadline, DEADLINE_MARGIN before the profile's timeout, and starts no request past it, a pacing
wait that crosses it included. Each fetch has a deadline of its own too, FETCH_SECONDS or the run's, whichever comes
first, for its connection, TLS handshake, head and body together: no connect waits past it, and a watchdog shuts the
socket's descriptor there, so a reply sent one byte at a time ends at it, under REQUEST_TIMEOUT for each read. A head
not whole by then is no answer, and a body still arriving is kept as far as it came, with `truncated: true`. It sends
no faster than --rate. It reached its target when at least one script got any HTTP status; when none did, it exits
NOT_REACHED after its summary, and Knight records a failed call.
"""

from __future__ import annotations

import argparse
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
from dataclasses import dataclass

MAX_BODY = 1024 * 1024  # bytes kept from one script; past it the read stops and the script is refused before the scan
PAST_CAP = f"refused before the scan: the body is past the body cap of {MAX_BODY} bytes"
MAX_SCRIPTS = 64
MAX_PATH = 256
MAX_PER_SCRIPT = 512
MAX_ENDPOINTS = 4096
MAX_FIELD = 256
REQUEST_TIMEOUT = 20  # seconds one socket read may wait
FETCH_SECONDS = 60  # seconds one fetch may take, its connection, head and body together
DEADLINE_MARGIN = 60
NOT_REACHED = 4
USER_AGENT = "knight-api-map (authorized security test)"
METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
WRAPPERS = {name.lower(): name for name in METHODS}
# One path segment's characters: RFC 3986's unreserved and sub-delims, with ':' and '@' and percent escapes. No
# space, comma, backslash, quote or non-ASCII character.
SEGMENT = r"(?:[A-Za-z0-9._~!$&'()*+;=:@-]|%[0-9A-Fa-f]{2}|\{\})*"
PATH = re.compile(rf"/(?!/){SEGMENT}(?:/{SEGMENT})*")
# A script path the harness may list: a path as above, with a query of the same characters and '/' and '?'.
SCRIPT_PATH = re.compile(rf"{PATH.pattern}(?:\?[A-Za-z0-9._~!$&'()*+;=:@/?%-]*)?")
ABSOLUTE = re.compile(r"(https?)://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?(/[^?#]*)?(?:[?#].*)?", re.DOTALL)
NAMED_SEGMENT = re.compile(r"(?<=/)(?:\{[A-Za-z_][A-Za-z0-9_]*\}|:[A-Za-z_][A-Za-z0-9_]*)(?=/|$)")
IDENT = re.compile(r"[A-Za-z0-9_$]")


@dataclass(frozen=True)
class Origin:
    scheme: str
    name: str
    port: int

    def path_of(self, url: str) -> str | None:
        """The path part of an absolute `url` on this origin, or None for any other scheme, name or port."""
        m = ABSOLUTE.fullmatch(url)
        if m is None:
            return None
        scheme, name, port = m.group(1), m.group(2).lower(), m.group(3)
        number = int(port) if port else (80 if scheme == "http" else 443)
        if (scheme, name, number) != (self.scheme, self.name.lower(), self.port):
            return None
        return m.group(4) or "/"


@dataclass(frozen=True)
class Endpoint:
    path: str
    method: str | None
    offset: int


@dataclass
class Literal:
    start: int
    end: int
    pieces: list[str]  # the literal's text, with one "" piece for each template substitution


def literals(text: str) -> list[Literal]:
    """Every string and template literal of `text` outside comments, in order. One pass; an unclosed literal ends it.
    Regular expression literals are not told apart from division, so a quote inside one can shift what follows."""
    out: list[Literal] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif c in "'\"":
            j = i + 1
            buf: list[str] = []
            while j < n and text[j] != c and text[j] != "\n":
                if text[j] == "\\":
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n or text[j] != c:
                return out
            out.append(Literal(i, j + 1, ["".join(buf)]))
            i = j + 1
        elif c == "`":
            end = _template(text, i, out)
            if end is None:
                return out
            i = end
        else:
            i += 1
    return out


def _template(text: str, start: int, out: list[Literal]) -> int | None:
    """Read the template literal at `start` into `out` and return the index past it; None when it never closes. Each
    `${...}` is one empty piece, and its expression is skipped by brace depth, strings inside it included. A piece's
    characters are gathered and joined once, so a literal as long as the body cap costs time that grows with its length."""
    pieces: list[str] = []
    buf: list[str] = []
    i, n = start + 1, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            buf.append(text[i:i + 2])
            i += 2
        elif c == "`":
            out.append(Literal(start, i + 1, [*pieces, "".join(buf)]))
            return i + 1
        elif c == "$" and text.startswith("${", i):
            depth, i = 1, i + 2
            while i < n and depth:
                if text[i] == "{":
                    depth += 1
                elif text[i] == "}":
                    depth -= 1
                elif text[i] in "'\"`":
                    quote, i = text[i], i + 1
                    while i < n and text[i] != quote:
                        i += 2 if text[i] == "\\" else 1
                i += 1
            if depth:
                return None
            pieces += ["".join(buf), ""]
            buf = []
        else:
            buf.append(c)
            i += 1
    return None


def as_path(lit: Literal, origin: Origin) -> str | None:
    """The path template a literal names on `origin`, or None. A substitution becomes `{}`."""
    raw = "{}".join(lit.pieces[0::2]) if len(lit.pieces) > 1 else lit.pieces[0]
    if raw.startswith(("http://", "https://")):
        found = origin.path_of(raw)  # a substitution in the name or port matches no origin, as `{}` is no name
        if found is None:
            return None
        raw = found
    raw = re.split(r"[?#]", raw, maxsplit=1)[0]
    if not raw.startswith("/") or raw.startswith("//") or len(raw) > MAX_PATH:
        return None
    path = NAMED_SEGMENT.sub("{}", raw)
    if path == "/" or PATH.fullmatch(path) is None:
        return None
    return path


def _before(text: str, i: int) -> int:
    while i > 0 and text[i - 1] in " \t\r\n":
        i -= 1
    return i


def _callee(text: str, i: int) -> str | None:
    """The dotted name just before the '(' that precedes index `i`, or None when no call opens there."""
    j = _before(text, i)
    if j == 0 or text[j - 1] != "(":
        return None
    k = _before(text, j - 1)
    m = k
    while m > 0 and (IDENT.match(text[m - 1]) or text[m - 1] == "."):
        m -= 1
    return text[m:k] or None


def _second_argument(text: str, i: int) -> int | None:
    """From index `i` inside a call's first argument: the index of the comma that starts the second argument, -1 when
    the call closes first, None when neither shows within 200 characters. Brackets nest; a string ends the look."""
    depth = 0
    for j in range(i, min(len(text), i + 200)):
        c = text[j]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                return -1 if c == ")" else None
            depth -= 1
        elif c == "," and depth == 0:
            return j
        elif c in "'\"`":
            return None
    return None


def method_of(text: str, lit: Literal, previous: Literal | None) -> str | None:
    callee = _callee(text, lit.start)
    if callee is not None:
        last = callee.rsplit(".", 1)[-1]
        if last == "fetch":
            comma = _second_argument(text, lit.end)
            if comma is None:
                return None
            if comma < 0:
                return "GET"
            m = re.match(r"\s*\{[^{}]*?\bmethod\s*:\s*(['\"`])([A-Za-z]+)\1", text[comma + 1:comma + 201])
            word = m.group(2).upper() if m else None
            return word if word in METHODS else None
        if "." in callee and last.lower() in WRAPPERS and last == last.lower():
            return WRAPPERS[last]
        return None
    # `x.open("POST", "/path")`: the literal before this one, then a comma, inside an open( call.
    if previous is not None and previous.end <= lit.start:
        between = text[previous.end:lit.start].strip()
        callee = _callee(text, previous.start)
        if between == "," and callee is not None and callee.rsplit(".", 1)[-1] == "open":
            word = previous.pieces[0].upper() if len(previous.pieces) == 1 else None
            return word if word in METHODS else None
    return None


def endpoints(text: str, origin: Origin, cap: int | None = None) -> list[Endpoint]:
    """The endpoints `text` names on `origin`, each (path, method) once at its first offset, at most `cap`
    (MAX_PER_SCRIPT by default)."""
    limit = MAX_PER_SCRIPT if cap is None else cap
    out: list[Endpoint] = []
    if limit <= 0:
        return out
    seen: set[tuple[str, str | None]] = set()
    previous: Literal | None = None
    for lit in literals(text):
        path = as_path(lit, origin)
        if path is not None:
            method = method_of(text, lit, previous)
            if (path, method) not in seen:
                seen.add((path, method))
                out.append(Endpoint(path, method, lit.start))
                if len(out) >= limit:
                    break
        previous = lit
    return out


# The fetcher.


class _Connection(http.client.HTTPSConnection):
    """An HTTPS connection to the approved address that sends the in-scope name as its Server Name Indication (SNI) and
    checks no certificate."""

    def __init__(self, address: str, port: int, name: str) -> None:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        super().__init__(address, port, timeout=REQUEST_TIMEOUT, context=context)
        self._name = name
        self._context = context
        # The fetch's deadline, which stops the connection before its handshake when it came while the socket connected.
        self.expired: threading.Event | None = None

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout)
        # wrap_socket detaches `sock`, so the watchdog is handed the TLS socket before any byte of the handshake, which
        # then runs on it, under the fetch's deadline.
        tls = self._context.wrap_socket(sock, server_hostname=self._name, do_handshake_on_connect=False)
        self.sock = tls
        if self.expired is not None and self.expired.is_set():
            raise TimeoutError("the fetch's deadline passed before its handshake")
        tls.do_handshake()


def gate_spelling(target: str) -> str:
    """A target as the gate spells it, as containers/agent-probe/probe.py writes it: lower case, one trailing dot removed, an IP address
    in its one form, and an IPv4-mapped IPv6 address as its IPv4 address."""
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def host_header(target: str, scheme: str, port: int) -> str:
    """The Host header: the target as the gate spells it, an IPv6 address in brackets, and the port when it is not the scheme's
    own. Knight's own findings.host_header writes the same, and a test holds the two together."""
    host = gate_spelling(target)
    host = f"[{host}]" if ":" in host else host
    return host if port == (443 if scheme == "https" else 80) else f"{host}:{port}"


def _expire(conn: http.client.HTTPConnection, expired: threading.Event) -> None:
    """A fetch's deadline, run by its watchdog: shut the descriptor of the connection's socket, so a read waiting on it
    ends now. It is socket.socket's own shutdown, under TLS too: SSLSocket.shutdown drops its TLS object before it
    shuts, and a read in flight in the main thread would then raise ValueError or AttributeError, which nothing catches,
    or take the raw bytes as the body."""
    expired.set()
    sock = conn.sock
    if sock is not None:
        try:
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass


def fetch(args: argparse.Namespace, path: str, until: float) -> tuple[int, str | None, bytes, bool, bool]:
    """One GET of `path` by the monotonic time `until`: (status, content type, body up to MAX_BODY, truncated, past
    the cap). Truncated when the body kept is not the whole body: past the cap, a read that broke before its end, or a
    body still arriving at `until`. Raises OSError or HTTPException when no status line arrives by then."""
    conn: http.client.HTTPConnection
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError("the fetch's deadline passed before it connected")
    expired = threading.Event()
    if args.scheme == "https":
        conn = _Connection(args.address, args.port, args.host)
        conn.expired = expired
    else:
        conn = http.client.HTTPConnection(args.address, args.port, timeout=REQUEST_TIMEOUT)
    # No connect, handshake or read waits past the fetch's deadline, so a fetch begun near the run's deadline ends by it.
    conn.timeout = min(REQUEST_TIMEOUT, left)
    host = host_header(args.host, args.scheme, args.port)
    watchdog = threading.Timer(max(0.0, until - time.monotonic()), _expire, (conn, expired))
    watchdog.start()
    try:
        conn.connect()
        if expired.is_set():
            # The deadline came while the socket was not yet there to shut.
            raise TimeoutError("the fetch's deadline passed while it connected")
        conn.putrequest("GET", path, skip_host=True, skip_accept_encoding=True)
        for name, value in (("Host", host), ("User-Agent", USER_AGENT), ("Accept", "*/*"),
                            ("Accept-Encoding", "identity"), ("Connection", "close")):
            conn.putheader(name, value)
        conn.endheaders()
        response = conn.getresponse()
        if expired.is_set():
            # The head may have ended only because the watchdog shut the socket: a head not whole by then is no answer.
            raise TimeoutError("the fetch's deadline passed before its head was whole")
        ctype = response.getheader("Content-Type")
        body = bytearray()
        truncated = past_cap = False
        if 200 <= response.status < 300:
            while len(body) <= MAX_BODY and not expired.is_set():
                try:
                    # One read of the socket at most, so a read the watchdog cuts loses no byte that came before it,
                    # in a chunked body too.
                    chunk = response.read1(min(65536, MAX_BODY + 1 - len(body)))
                except (OSError, http.client.HTTPException):
                    truncated = True
                    break
                if not chunk:
                    break
                body += chunk
            if len(body) > MAX_BODY:
                del body[MAX_BODY:]
                truncated = past_cap = True
            # A reply that closed short of its Content-Length gives an empty read and no error: http.client still counts
            # the bytes it owes, None for a chunked body or one read to the close, so a body that ends owing any is cut.
            truncated = truncated or expired.is_set() or bool(response.length)
        return response.status, None if ctype is None else ctype[:MAX_FIELD], bytes(body), truncated, past_cap
    finally:
        watchdog.cancel()
        conn.close()


def script_path(value: str) -> str:
    if len(value) > MAX_FIELD or SCRIPT_PATH.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(f"not a script path of the origin: {value[:MAX_FIELD]!r}")
    return value


def script_list(value: str) -> list[str]:
    paths = [script_path(p) for p in value.split(",")] if value else []
    if not paths or len(paths) > MAX_SCRIPTS:
        raise argparse.ArgumentTypeError(f"between 1 and {MAX_SCRIPTS} script paths")
    return list(dict.fromkeys(paths))


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="map.py", allow_abbrev=False, description=__doc__.split("\n", 1)[0])
    p.add_argument("--address", required=True)
    p.add_argument("--host", type=gate_spelling, required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    p.add_argument("--rate", type=float, required=True, help="requests per second, at most")
    p.add_argument("--timeout", type=int, required=True, help="the profile's timeout in seconds")
    p.add_argument("--scripts", type=script_list, required=True, help="the script paths, comma separated")
    return p.parse_args(argv)


def emit(record: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    origin = Origin(args.scheme, args.host, args.port)
    deadline = time.monotonic() + max(args.timeout - DEADLINE_MARGIN, 1)
    gap = 1.0 / args.rate if args.rate > 0 else 1.0
    answered = total = 0
    stopped: str | None = None
    last = 0.0
    for path in args.scripts:
        if time.monotonic() >= deadline:
            stopped = "deadline"
            break
        wait = last + gap - time.monotonic()
        if wait > 0:
            time.sleep(wait)
            if time.monotonic() >= deadline:
                stopped = "deadline"
                break
        last = time.monotonic()
        try:
            until = min(time.monotonic() + FETCH_SECONDS, deadline)
            status, ctype, body, truncated, past_cap = fetch(args, path, until)
        except (OSError, http.client.HTTPException) as exc:
            print(f"api-map: {path}: no answer ({type(exc).__name__})", file=sys.stderr)
            emit({"kind": "script", "path": path, "status": None, "content_type": None, "sha256": None, "size": 0,
                  "truncated": False})
            continue
        answered += 1
        ok = 200 <= status < 300
        digest = hashlib.sha256(body).hexdigest() if ok else None
        emit({"kind": "script", "path": path, "status": status, "content_type": ctype, "sha256": digest,
              "size": len(body), "truncated": truncated})
        if not ok or stopped == "cap":
            continue
        if past_cap:
            print(f"api-map: {path}: {PAST_CAP}", file=sys.stderr)
            continue
        room = min(MAX_PER_SCRIPT, MAX_ENDPOINTS - total)
        for e in endpoints(body.decode("utf-8", "replace"), origin, room):
            emit({"kind": "endpoint", "script": path, "script_sha256": digest, "path": e.path, "method": e.method,
                  "offset": e.offset})
            total += 1
        if total >= MAX_ENDPOINTS:
            stopped = "cap"
    emit({"kind": "summary", "scripts": len(args.scripts), "answered": answered, "endpoints": total,
          "reached": answered > 0, "stopped": stopped})
    sys.stdout.flush()
    return 0 if answered else NOT_REACHED


if __name__ == "__main__":
    sys.exit(main())
