#!/usr/local/bin/python
"""Knight's Web Cache Vulnerability Scanner wrapper, the entrypoint of the wcvs image.

Knight's profile (profiles/web/web-cache-vulnerability-scanner.scan.yaml)
hands this script six flags, each exactly once and each as two arguments, in
any order:

    --address   the IP address the gate approved, IPv4 or IPv6
    --target    the call's target, a host name or an IP address
    --port      the one port the call names, 1 to 65535
    --scheme    http or https
    --rate      the scope's requests a second per target, 1 to 10000
    --timeout   seconds WCVS waits on one request, 1 to MAX_TIMEOUT

Each value is checked before anything runs, and any other argument, a flag
given twice, a flag missing or a value off its form ends the run with one
fixed line on standard error that quotes no value.

Knight's own cache deception check comes first (deception.py, which says what it asks for and what counts as found): GET
requests for / and for 34 made-up paths, 75 at most, each with the Host a browser would send and nothing else, paced and checked
as the proxy's own are. Its first two ask for the bare page, with no knightcb, as any visitor does. So where a cache
drops the query from its key, the plain page lies there before the key check asks for one that could hold its value.

The cache key comes next. Before WCVS runs, the
script sends three GET requests for / to the approved address, paced at the
scope's rate: knightcb=A, then knightcb=A again KEY_GAP seconds later, then
knightcb=B, where A and B are two values drawn at random for this run. The
first must be a miss, the second a hit and the third a miss, each read from a
cache header WCVS itself reads (age, x-cache, cf-cache-status and the rest of
its list), so a request whose knightcb differs is known to reach a cache
entry of its own. Otherwise WCVS never runs. When the deception check asked for its paths, the script then prints
what it saw, with its own requests for the proxy's counts, beside {"knight_run": {"no_key": true}}, and exits 0; when it did not, the call ends with the one
line NO_KEY on standard error, or NO_TLS when no connection over https got through its handshake.

Over https every connection to the target, the key check's too, makes its
handshake first and checks the certificate for the call's target against the
trust list of tlspipe.py alone, before a byte of a request goes out. A
certificate that fails ends the call: the script stops WCVS, dials nothing
more and prints {"knight_run": {"refused": <a word of tlspipe.FAULTS>,
"opened": <the connections whose certificate had passed>}}, and nothing else.

Then the script starts its proxy on the loopback address and runs exactly one
command, with no shell and nothing on standard input:

    /opt/knight/bin/wcvs -u http://<target>:<port>/ -cb knightcb
        -ot <TECHNIQUES> -r 0 -rr <rate> -t 1 -to <timeout>
        -gr -gp /tmp/out/ -nc -ns -up -purl http://127.0.0.1:<proxy port>

The URL is an http one whatever the call's scheme: WCVS speaks plain http to
the proxy, which reads each request, and the proxy speaks https to the target.
The port stands in it, and so in every Host header, but for 443 over https,
which a browser leaves out too. WCVS sends every request through the proxy. The
proxy takes only a `CONNECT` to the call's target and port, then reads one
request a tunnel and refuses, and closes on, any it does not parse: a method
other than GET, HEAD or POST, a Transfer-Encoding header, more than one
Content-Length or one off its form, a bare line feed or carriage return, a
head over MAX_HEAD bytes, a folded or malformed header, a control byte in a
value, anything but exactly one Host header whose value is the call's
authority, a path other than / before its query, the one path
the key check proves the cache keys knightcb on, or a byte past
the request's body. A request it takes it writes out again, line by
line, with Connection: close and exactly Content-Length body bytes, and sends
it to the approved address and port alone, paced at the scope's rate. Its
reply goes back with Connection: close, so each request opens a tunnel of
its own.

The proxy holds every request to the cache buster: a request
with a well-formed knightcb, cb and twelve digits as WCVS writes it, keeps
it; a request with a knightcb in any other form or spelling is refused; a
request with none gets the one knightcb this run drew from secrets when the
proxy started, which differs from A and B.

The exit code and the tested claim come from WCVS's report and the proxy's
counts, never from WCVS's own exit status. A run the clock stops at
WALL_SECONDS has no report, since WCVS writes its last at its end. For such a run
alone the script uses what it read of WCVS's standard output (Progress): it
prints knight_deception and knight_proxy beside knight_run, which holds `began`, the techniques that
began, in their order, the last one stopped, and `confirmed`, how many
poisonings each had said it confirmed, and exits 0. WCVS
writes its report when it starts, with the duration Not finished yet, and
again when it ends; it exits 1 on a fatal error. The script takes the one
report WCVS left in /tmp/out/ only when its duration is one Go writes for a
finished scan, it names exactly the call's URL, WCVS found the knightcb
buster, the proxy forwarded at least one request and the target answered at
least one of them. Then it prints the report's bytes on standard output with two keys put first: knight_deception, what the
deception check saw and the origin it asked, and knight_proxy,
which holds, over https, the origin it reached (url), and the proxy's forwarded count, every request it sent on, the count
of those the target did not answer (upstream_failed, so it answered the
difference) and its refused count under every
reason, and, when the target refused some of them by status
(BLOCKS), a key target with how many of each and whether that was every
answer it gave, a 401 left out. A reply with a status of GATEWAY is a gateway's word
for a target that gave none, so it counts under upstream_failed too. Then it prints one line of the proxy's counts on standard
error, and exits 0. A report that already holds a key of Knight's own is refused. Anything else prints nothing on standard
output, the counts and one fixed line on standard error, and exits 2.
Knight's parser, parse.wcvs_json_v1, reads the report. Standard library
only.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from typing import Any, NamedTuple
from urllib.parse import unquote

import deception
import tlspipe

BINARY = "/opt/knight/bin/wcvs"
OUT = "/tmp/out"
BUSTER = "knightcb"
# The techniques WCVS runs, by the words its -ot flag matches: every one but request smuggling, which dials the target
# on its own past any proxy, and response splitting, which is a request smuggling test too.
TECHNIQUES = "deception,cookies,css,forwarding,dos,headers,parameters,fatget,cloaking,pollution,encoding"
THREADS = 1
FLAGS = ("address", "target", "port", "scheme", "rate", "timeout")
MAX_RATE = 10000
MAX_TIMEOUT = 30
SCHEMES = ("http", "https")
# The longest a run may take, the deception check and the key check in it: their 78 requests end within 7,020 s with a target that
# takes the longest timeout, 30 s, for each connection, each handshake and each answer. WCVS sends about 9,500 requests to a target that keys on knightcb, one at a time at the
# scope's rate; at 5 a second that is over half an hour. The profile's timeout_seconds, 7260, is 60 s above this.
WALL_SECONDS = 7200
# How often the script looks whether a certificate has ended the call.
LOOK_SECONDS = 0.2
# Seconds between the key check's two requests for A, so a cache that stores a reply a moment after it sends it has
# stored it by the second.
KEY_GAP = 2.0
MAX_CONNECT_HEAD = 4096
MAX_HEAD = 32 * 1024
MAX_BODY = 1024 * 1024
MAX_RESPONSE_HEAD = 64 * 1024
MAX_RESPONSE = 16 * 1024 * 1024
MAX_REPORT = 32 * 1024 * 1024
# The most bytes read of one answer to the deception check: its page, and as much again for a transfer coding's marks.
MAX_ANSWER = 2 * deception.MAX_PAGE
NO_KEY = "not tested: no isolating cache key"
NO_TLS = "not tested: no connection to the port got through a TLS handshake"
NOT_FINISHED = "Not finished yet"
FAILED = 2

METHODS = ("GET", "HEAD", "POST")
# The cache headers WCVS reads a hit from (utils.go analyzeCacheIndicator and checkCacheHit in 2.0.0) whose hit is a
# value holding hit or cached. x-iinfo, x-cache-hits and x-cc-via have rules of their own there and are left out.
INDICATORS = frozenset((
    "x-cache", "cf-cache-status", "x-drupal-cache", "x-varnish-cache", "akamai-cache-status", "server-timing", "x-nc",
    "x-hs-cf-cache-status", "x-proxy-cache", "x-cache-status", "x-cache-info", "x-rack-cache", "cdn_cache_status",
    "cache_status", "x-akamai-cache", "x-akamai-cache-remote", "x-cache-remote", "x-litespeed-cache", "x-kinsta-cache",
    "x-ac", "cache-status", "ki-cf-cache-status", "eo-cache-status", "x-77-cache", "x-cache-lookup"))
# For the deception check, which must never call a site clean by a header that is not a cache's: an application writes Server-Timing
# too, so of that one only a content delivery network's own metric counts. And the words by which a cache says that it kept a copy,
# though it asked the site again or gave an old one.
CDN_TIMING = re.compile(r"(?:^|,)\s*cdn-cache\b[^,]*")
# RFC 9211's word for an answer the cache stores as it passes it on.
STORED = re.compile(r";\s*stored\s*(?:;|,|$)")
KEPT_WORDS = re.compile(r"\b(?:stale|expired|updating|revalidated)\b")
HOP = frozenset((b"connection", b"keep-alive", b"proxy-connection"))
# Every reason the proxy refuses a connection or a request under, the closed words its counts are kept by. The parser
# holds the same list (parse.WCVS_REFUSALS) and reads the counts from the key the script puts first in the report.
REASONS = ("connect", "line_break", "head_size", "incomplete", "request_line", "method", "path", "header", "host",
           "transfer_encoding", "content_length", "buster", "pipelined")
PROXY_KEY = "knight_proxy"
# The key of Knight's own for a run with no report. WCVS never writes it.
RUN_KEY = "knight_run"
# The key of Knight's own for what its deception check saw, in every document the script prints but a refused certificate's.
OWN_KEY = "knight_deception"
CHUNK = re.compile(rb"[0-9A-Fa-f]{1,8}")
# What WCVS 2.0.0 prints as each technique begins: a line of dashes (DASHES), this heading after a bar, the same line again. In the
# order it runs them, which is TECHNIQUES' own.
HEADINGS = {
    "deception": "Web Cache Deception", "cookies": "Cookie Poisoning", "css": "CSS Poisoning",
    "forwarding": "Multiple Forwarding Headers Poisoning", "dos": "Cache Poisoned Denial Of Service", "headers": "Header Poisoning",
    "parameters": "Query Parameter Poisoning", "fatget": "Fat GET Poisoning", "cloaking": "Parameter Cloaking Poisoning",
    "pollution": "Parameter Pollution Poisoning", "encoding": "Parameter Encoding Poisoning"}
# The whole line, one space and its 62 dashes: a few words of a page can stand on lines of their own, and three such lines are more
# than WCVS quotes of one.
DASHES = b" " + b"-" * 62
# The first of the lines WCVS prints for one confirmed poisoning. The ones after it start alike and can quote the page.
CONFIRMED = re.compile(rb"\[\+\] (?!URL: |Reason: |Reflections: |Curl ).*was successfully (?:poisoned|decepted)!.*")
# The most bytes held of one line WCVS prints: more than any heading, and the rest of a longer line is dropped.
MAX_LINE = 4096
# The statuses a proxy or a gateway answers with for a target that did not, held equal to knight.parse.GATEWAY by a test, and
# those by which a target or a filter refuses a request. Any other 5xx is no refusal here: a site that fails on a poisoned
# request is what one of the techniques looks for.
GATEWAY = frozenset({429, 502, 503, 504})
BLOCKS = frozenset({401, 403, 407}) | GATEWAY
STATUS = re.compile(rb"HTTP/1\.[0-9] ([0-9]{3})(?=[ \r\n]|$)")
REPORT_NAME = re.compile(r"WCVS_[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}_[A-Za-z0-9]{8}_Report\.json")
# What Go's time.Duration.String writes: 0s, a count of ns, µs or ms under a second, or hours, minutes and seconds.
GO_DURATION = re.compile(r"0s|(?:[0-9]+h)?(?:[0-9]+m)?[0-9]+(?:\.[0-9]+)?s|[0-9]+(?:\.[0-9]+)?(?:ms|µs|ns)")
WELL_FORMED = re.compile(r"knightcb=cb[0-9]{12}")
TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
HEADER = re.compile(rb"([^:]*):[ \t]*(.*?)[ \t]*")
CTL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
BARE_LF = re.compile(rb"(?<!\r)\n")
BARE_CR = re.compile(rb"\r(?!\n)")
LENGTH = re.compile(rb"0|[1-9][0-9]{0,15}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


class Refused(Exception):
    """A flag or a run Knight does not allow, in fixed words that quote no value."""


class Fault(Exception):
    """A certificate ended the call: its word of tlspipe.FAULTS, and how many connections had passed before."""

    def __init__(self, word: str, opened: int) -> None:
        super().__init__(word)
        self.word, self.opened = word, opened


class _Drop(Exception):
    """A request the proxy refuses, by the reason its count is kept under."""


class Call(NamedTuple):
    address: str
    target: str
    port: int
    rate: int
    timeout: int
    scheme: str = "http"

    @property
    def authority(self) -> str:
        """The Host header of every request: the target and its port, but for 443 over https."""
        return self.target if (self.scheme, self.port) == ("https", 443) else f"{self.target}:{self.port}"

    @property
    def visitor(self) -> str:
        """The Host header a browser sends: the port left out for 80 over http too. WCVS cannot leave that one out."""
        return self.target if (self.scheme, self.port) == ("http", 80) else self.authority

    @property
    def url(self) -> str:
        """The URL WCVS is handed and names in its report. It speaks plain http to the proxy, whatever the call's scheme."""
        return f"http://{self.authority}/"

    @property
    def tunnel(self) -> str:
        """What WCVS's `CONNECT` names: the URL's host and port, 80 where the URL leaves it out, as for any http URL."""
        return self.authority if self.authority != self.target else f"{self.target}:80"

    @property
    def origin(self) -> str:
        """The approved origin, which the records name."""
        return f"{self.scheme}://{self.authority}/"


def _whole(value: str, least: int, most: int, words: str) -> int:
    # isdigit is true for digits of other scripts, so the value is held to ASCII; a leading zero is refused so each
    # number has one spelling.
    if not (value.isascii() and value.isdigit()) or (len(value) > 1 and value[0] == "0") or not least <= int(value) <= most:
        raise Refused(words)
    return int(value)


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if "%" in value or (ip.version == 4 and str(ip) != value):
        return None
    return ip


def _address(value: str) -> str:
    ip = _ip(value)
    if ip is None:
        raise Refused("the address is not an IP address")
    return ip.compressed


def _target(value: str) -> str:
    # A host name of letters, digits and dashes, or an IP address; an IPv6 one goes in brackets. A name is written in
    # lower case, so the URL WCVS reports is the one this script checks it against.
    words = "the target is not a host name or an IP address"
    lowered = value.lower()
    if ":" in lowered:
        ip = _ip(lowered)
        if ip is None or ip.version != 6:
            raise Refused(words)
        return f"[{ip.compressed}]"
    labels = lowered.split(".")
    if not value.isascii() or len(lowered) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise Refused(words)
    if labels[-1].isdigit():
        ip = _ip(lowered)
        if ip is None:
            raise Refused(words)
        return ip.compressed
    return lowered


def _given(argv: list[str]) -> dict[str, str]:
    words = "the flags are not the six the profile passes, each once"
    if len(argv) != 2 * len(FLAGS):
        raise Refused(words)
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in FLAGS or name in given:
            raise Refused(words)
        given[name] = value
    return given


def parse_flags(argv: list[str]) -> Call:
    """The call these flags name, or Refused."""
    given = _given(argv)
    address = _address(given["address"])
    target = _target(given["target"])
    port = _whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535")
    if given["scheme"] not in SCHEMES:
        raise Refused("the scheme is not http or https")
    rate = _whole(given["rate"], 1, MAX_RATE, f"the rate is not a whole number from 1 to {MAX_RATE}")
    timeout = _whole(given["timeout"], 1, MAX_TIMEOUT, f"the timeout is not a whole number from 1 to {MAX_TIMEOUT}")
    return Call(address, target, port, rate, timeout, given["scheme"])


def command(call: Call, proxy_port: int) -> list[str]:
    """The one WCVS command line Knight runs for this call, through the proxy on this port."""
    return [BINARY, "-u", call.url, "-cb", BUSTER, "-ot", TECHNIQUES, "-r", "0", "-rr", str(call.rate),
            "-t", str(THREADS), "-to", str(call.timeout), "-gr", "-gp", OUT + "/", "-nc", "-ns",
            "-up", "-purl", f"http://127.0.0.1:{proxy_port}"]


def buster() -> str:
    """A cache buster value in the form WCVS writes one: cb and twelve digits, from secrets."""
    return "cb" + str(100000000000 + secrets.randbelow(900000000000))


def key_busters() -> tuple[str, str]:
    """The key check's A and B, two values that differ."""
    a = buster()
    b = buster()
    while b == a:
        b = buster()
    return a, b


def hit(headers: list[tuple[str, str]]) -> bool:
    """Whether a reply's headers say it came from the cache, read as WCVS reads them."""
    for name, value in headers:
        if name == "age" and value not in ("", "0"):
            return True
        if name in INDICATORS and ("hit" in value.lower() or "cached" in value.lower()):
            return True
    return False


def copy_kept(headers: list[tuple[str, str]]) -> bool | None:
    """Whether a reply's cache headers say that the cache kept a copy, for the deception check; None for a reply with none."""
    own = [(name, "".join(CDN_TIMING.findall(value.lower())) if name == "server-timing" else value.lower()) for name, value in headers]
    own = [(name, value) for name, value in own if name == "age" or (name in INDICATORS and (value or name != "server-timing"))]
    return hit(own) or any(name != "age" and KEPT_WORDS.search(value) for name, value in own) if own else None


def _client_head(sock: socket.socket, cap: int) -> tuple[bytes, bytes]:
    """A client's head up to its blank line and the bytes read past it, or _Drop.

    A bare line feed or carriage return is refused as soon as it arrives, so a head that ends in one is not waited on.
    """
    data = b""
    while b"\r\n\r\n" not in data:
        if BARE_LF.search(data) or BARE_CR.search(data.rstrip(b"\r")):
            raise _Drop("line_break")
        if len(data) > cap:
            raise _Drop("head_size")
        chunk = sock.recv(65536)
        if not chunk:
            raise _Drop("incomplete")
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    if BARE_LF.search(head) or BARE_CR.search(head):
        raise _Drop("line_break")
    if len(head) + 4 > cap:
        raise _Drop("head_size")
    return head, rest


def _recv_head(sock: socket.socket, cap: int) -> tuple[bytes, bytes] | None:
    """A reply's head up to its blank line and the bytes read past it, or None when it closed or passed the cap."""
    data = b""
    while b"\r\n\r\n" not in data:
        if len(data) > cap:
            return None
        chunk = sock.recv(65536)
        if not chunk:
            return None
        data += chunk
    head, rest = data.split(b"\r\n\r\n", 1)
    if len(head) + 4 > cap:
        return None
    return head, rest


def _unchunked(body: bytes) -> bytes | None:
    """A chunked body with its coding taken off, or None while it is not whole or is off its form."""
    out, at = bytearray(), 0
    while (end := body.find(b"\r\n", at)) >= 0:
        size = body[at:end].split(b";", 1)[0].strip()
        if not CHUNK.fullmatch(size):
            return None
        at, length = end + 2, int(size, 16)
        if length == 0:
            return bytes(out) if body[at:] == b"\r\n" or body.endswith(b"\r\n\r\n") else None
        if body[at + length:at + length + 2] != b"\r\n":
            return None
        out += body[at:at + length]
        at += length + 2
    return None


def _more(sock: socket.socket, data: bytearray, until: float) -> bool:
    """Read on into `data`; False once the peer has ended, and TimeoutError when the time is up."""
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError
    sock.settimeout(left)
    chunk = sock.recv(65536)
    data += chunk
    return bool(chunk)


def _head_by(sock: socket.socket, until: float) -> tuple[bytes, bytes] | None:
    """A reply's head up to its blank line and the bytes read past it, all by `until`, or None when no HTTP/1 head came whole."""
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) > MAX_RESPONSE_HEAD or not _more(sock, data, until):
            return None
    head, _, rest = bytes(data).partition(b"\r\n\r\n")
    return (head, rest) if head.startswith(b"HTTP/1.") and len(head) + 4 <= MAX_RESPONSE_HEAD else None


def _whole_answer(sock: socket.socket, until: float) -> tuple[bytes, bytes | None, bool] | None:
    """A reply's head, its body with the transfer coding taken off, and whether it came whole, all read by `until`. The body is None
    for one larger than deception.MAX_PAGE, which is not read to its end, and for one that did not come whole; None when no
    HTTP/1 head came."""
    found = _head_by(sock, until)
    if found is None:
        return None
    head, rest = found
    fields = _headers(head)
    codings = [value.lower() for name, value in fields if name == "transfer-encoding"]
    lengths = {value for name, value in fields if name == "content-length"}
    if codings not in ([], ["chunked"]) or len(lengths) > 1 or any(not LENGTH.fullmatch(value.encode("latin-1")) for value in lengths):
        return head, None, False
    length = int(lengths.pop()) if lengths and not codings else None
    if length is not None and length > deception.MAX_PAGE:
        return head, None, True
    body, going = bytearray(rest), True
    while True:
        if length is not None and len(body) >= length:
            return head, bytes(body[:length]), True
        if codings and (not going or body.endswith(b"\r\n\r\n")):
            plain = _unchunked(bytes(body))
            if plain is not None:
                return head, plain if len(plain) <= deception.MAX_PAGE else None, True
        if not going:
            to_the_end = length is None and not codings
            return head, bytes(body) if to_the_end and len(body) <= deception.MAX_PAGE else None, to_the_end
        if len(body) > MAX_ANSWER:
            return head, None, True
        try:
            going = _more(sock, body, until)
        except OSError:
            return head, None, False


def _waiting(sock: socket.socket) -> bool:
    """Whether the peer has sent bytes not yet read, without waiting for any."""
    sock.setblocking(False)
    try:
        return bool(sock.recv(1, socket.MSG_PEEK))
    except BlockingIOError:
        return False
    finally:
        sock.setblocking(True)


def _headers(head: bytes) -> list[tuple[str, str]]:
    found = []
    for line in head.split(b"\r\n")[1:]:
        name, colon, value = line.partition(b":")
        if colon:
            found.append((name.strip().lower().decode("latin-1"), value.strip().decode("latin-1")))
    return found


def _with_buster(target: bytes, run_buster: str) -> tuple[bytes, bool]:
    """The target with the run's buster added when it has no knightcb, and whether it kept one of its own. One that only a
    semicolon sets apart is not its own: a cache that splits a query on & alone reads it as part of another parameter's
    value, and one that leaves that parameter out of its key would store the reply under the bare page, which every
    visitor gets. So the run's buster goes on as a parameter of its own."""
    path, mark, query = target.decode("ascii").partition("?")
    kept = False
    for parameter in query.split("&") if mark else []:
        for part in parameter.split(";"):
            name = part.partition("=")[0]
            for _ in range(4):
                name = unquote(name)
            if name.strip().lower() == BUSTER:
                if not WELL_FORMED.fullmatch(part):
                    raise _Drop("buster")
                kept = kept or part == parameter
    if kept:
        return target, True
    joint = "?" if not mark else ("&" if query else "")
    return f"{path}{mark}{query}{joint}{BUSTER}={run_buster}".encode("ascii"), False


def rewrite(head: bytes, run_buster: str, authority: str) -> tuple[bytes, int, bool]:
    """One request head written out again, its body's length and whether it kept its own buster, or _Drop.

    The head must hold exactly one Host header, its name in any case, whose value is the call's authority byte for
    byte. fasthttp 1.65.0, which WCVS 2.0.0 sends with, writes Host from the URL's host and port as it
    parsed them, port 80 included (uri.go 283 to 319, http.go 1608 to 1618, header.go 2541), so no other value is one
    WCVS's own requests carry. WCVS's forwarding and duplicate header checks put another value there, or a second
    Host; those are refused under host, as the key check proved the cache keys knightcb only with the call's own Host.
    """
    if BARE_LF.search(head) or BARE_CR.search(head):
        raise _Drop("line_break")
    line, *lines = head.split(b"\r\n")
    parts = line.split(b" ")
    if (len(parts) != 3 or parts[2] != b"HTTP/1.1" or not TOKEN.fullmatch(parts[0]) or not parts[1].startswith(b"/")
            or any(not 0x21 <= c <= 0x7E for c in parts[1]) or b"#" in parts[1]):
        raise _Drop("request_line")
    method, target, _ = parts
    if method.decode("ascii") not in METHODS:
        raise _Drop("method")
    # The key check proves the cache keys knightcb on / alone, so the proxy forwards no other path, whatever its
    # query: WCVS's CSS poisoning asks for others.
    if target.split(b"?", 1)[0] != b"/":
        raise _Drop("path")
    kept_headers = []
    lengths = []
    hosts = []
    for raw in lines:
        found = HEADER.fullmatch(raw)
        if found is None or not TOKEN.fullmatch(found.group(1)) or CTL.search(found.group(2)):
            raise _Drop("header")
        name, value = found.group(1), found.group(2)
        lowered = name.lower()
        if lowered == b"transfer-encoding":
            raise _Drop("transfer_encoding")
        if lowered == b"content-length":
            lengths.append(value)
        if lowered == b"host":
            hosts.append(value)
        if lowered not in HOP:
            kept_headers.append(name + b": " + value)
    if hosts != [authority.encode("ascii")]:
        raise _Drop("host")
    if len(lengths) > 1 or (lengths and not LENGTH.fullmatch(lengths[0])):
        raise _Drop("content_length")
    length = int(lengths[0]) if lengths else 0
    if length > MAX_BODY:
        raise _Drop("content_length")
    target, kept = _with_buster(target, run_buster)
    out = b"\r\n".join([method + b" " + target + b" HTTP/1.1", *kept_headers, b"Connection: close"]) + b"\r\n\r\n"
    return out, length, kept


def _response_head(head: bytes) -> bytes:
    """A reply's head with its connection headers replaced by one Connection: close."""
    line, *lines = head.split(b"\r\n")
    kept = [raw for raw in lines if raw.partition(b":")[0].strip().lower() not in HOP]
    return b"\r\n".join([line, *kept, b"Connection: close"]) + b"\r\n\r\n"


class Proxy:
    """The proxy WCVS sends every request through: one tunnel at a time, one request a tunnel, to one address."""

    def __init__(self, call: Call, avoid: set[str]):
        self.call = call
        drawn = buster()
        while drawn in avoid:
            drawn = buster()
        self.buster = drawn
        self.counts: dict[str, Any] = {"own_checks": 0, "key_checks": 0, "connects": 0, "forwarded": 0, "buster_added": 0, "buster_kept": 0,
                             "upstream_failed": 0, "refused": {}, "blocks": {}}
        self._lock = threading.Lock()
        self._last = 0.0
        self._stopping = threading.Event()
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        # Over https, the one context every connection of the call is checked by, the word a certificate failed with, and how many
        # connections had passed.
        self._tls = tlspipe.tls_context() if call.scheme == "https" else None
        self.fault: str | None = None
        self.opened = 0

    def _refuse(self, reason: str) -> None:
        self.counts["refused"][reason] = self.counts["refused"].get(reason, 0) + 1

    def _pace(self) -> None:
        # One request leaves for the target at most every 1 / rate seconds, the key check's and WCVS's alike.
        with self._lock:
            wait = self._last + 1.0 / self.call.rate - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()

    def _upstream(self) -> socket.socket:
        """A connection to the approved address, over https with its certificate checked for the call's target before it is given
        back, so no byte of a request comes before the check. After one that failed nothing is dialled again."""
        if self.fault is not None:
            raise ConnectionError("a certificate ended the call")
        sock = socket.create_connection((self.call.address, self.call.port), timeout=self.call.timeout)
        if self._tls is None:
            return sock
        try:
            checked = self._tls.wrap_socket(sock, server_hostname=self.call.target.strip("[]"))
        except ssl.SSLCertVerificationError as exc:
            self.fault = tlspipe.CERT_FAULTS.get(exc.verify_code, "cert_other")
            raise
        finally:
            sock.close()  # wrap_socket took the connection over, or failed
        self.opened += 1
        return checked

    def probe(self, value: str) -> list[tuple[str, str]] | None:
        """The reply headers to one key check GET of /?knightcb=value, or None when no reply head came back."""
        request = f"GET /?{BUSTER}={value} HTTP/1.1\r\nHost: {self.call.authority}\r\nConnection: close\r\n\r\n"
        self._pace()
        self.counts["key_checks"] += 1
        try:
            with self._upstream() as sock:
                sock.sendall(request.encode("ascii"))
                found = _head_by(sock, time.monotonic() + self.call.timeout)
        except OSError:
            return None
        return _headers(found[0]) if found is not None else None

    def set_apart(self) -> None:
        """Leave the deception check's requests out of what is counted from here on: what the target gave them says nothing of WCVS's,
        so a target that refuses every one of those is still said to."""
        self.counts.update({"own_checks": self.counts["forwarded"], "forwarded": 0, "upstream_failed": 0, "blocks": {}})

    def ask(self, path: str) -> deception.Answer | None:
        """The whole answer to one GET of `path` for the deception check, or None when none came whole. Counted as the requests the
        proxy sends on are, forwarded, and unanswered when no HTTP/1 head came back or a gateway answered, until set_apart."""
        if self.fault is not None:
            return None
        request = f"GET {path} HTTP/1.1\r\nHost: {self.call.visitor}\r\nConnection: close\r\n\r\n"
        self._pace()
        self.counts["forwarded"] += 1
        found = None
        try:
            with self._upstream() as sock:
                sock.sendall(request.encode("ascii"))
                found = _whole_answer(sock, time.monotonic() + self.call.timeout)
        except OSError:
            pass
        if self.fault is not None:
            self.counts["forwarded"] -= 1  # its certificate failed before a byte of it went out
            return None
        if found is None:
            self.counts["upstream_failed"] += 1
            return None
        head, body, whole = found
        self._read_status(head)
        status = STATUS.match(head)
        if status is None or not whole:
            return None
        headers = _headers(head)
        media = next((value for name, value in headers if name == "content-type"), "").partition(";")[0].strip().lower()
        kept = copy_kept(headers)
        named = {name: value for name, value in reversed(headers)}
        return deception.Answer(int(status[1]), media, body, kept is True, kept is not None, named.get("date"),
                                any(name == "cache-status" and STORED.search(value.lower()) is not None for name, value in headers))

    def start(self) -> int:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.settimeout(0.2)
        self._listener = listener
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return int(listener.getsockname()[1])

    def stop(self) -> None:
        self._stopping.set()
        if self._thread is not None:
            self._thread.join()
            self._thread = None
        if self._listener is not None:
            self._listener.close()
            self._listener = None

    def _serve(self) -> None:
        assert self._listener is not None
        while not self._stopping.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                continue
            with conn:
                try:
                    conn.settimeout(self.call.timeout)
                    self._tunnel(conn)
                except _Drop as drop:
                    self._refuse(str(drop))
                except OSError:
                    self._refuse("incomplete")

    def _tunnel(self, conn: socket.socket) -> None:
        # The tunnel: exactly `CONNECT` to the call's target and port, well-formed headers, and nothing sent behind it
        # before the reply. Anything else is refused under the one reason connect, with no reply.
        try:
            head, rest = _client_head(conn, MAX_CONNECT_HEAD)
        except _Drop:
            raise _Drop("connect") from None
        line, *lines = head.split(b"\r\n")
        if (line != f"CONNECT {self.call.tunnel} HTTP/1.1".encode("ascii") or rest or _waiting(conn)
                or any(HEADER.fullmatch(raw) is None or not TOKEN.fullmatch(raw.partition(b":")[0]) for raw in lines)):
            raise _Drop("connect")
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        self.counts["connects"] += 1
        head, body = _client_head(conn, MAX_HEAD)
        out, length, kept = rewrite(head, self.buster, self.call.authority)
        while len(body) < length:
            chunk = conn.recv(65536)
            if not chunk:
                raise _Drop("incomplete")
            body += chunk
        if len(body) > length or _waiting(conn):
            raise _Drop("pipelined")
        self.counts["buster_kept" if kept else "buster_added"] += 1
        self._forward(conn, out + body)

    def _read_status(self, head: bytes) -> None:
        """Count one reply by its status. A gateway's leaves its request among those the target did not answer."""
        found = STATUS.match(head)
        status = int(found[1]) if found is not None else 0
        self.counts["upstream_failed"] += status in GATEWAY
        if status in BLOCKS:
            self.counts["blocks"][str(status)] = self.counts["blocks"].get(str(status), 0) + 1

    def _forward(self, conn: socket.socket, request: bytes) -> None:
        """Send one request to the target and its reply back to WCVS. forwarded counts each request the proxy sends on,
        reached or not, and upstream_failed each of those the target did not answer with an HTTP/1 reply head, whether
        it could not be reached, sent none or sent something else, or a gateway answered for it, so the target answered the difference; once a head
        came back, a failure on WCVS's side of the tunnel counts nothing."""
        self._pace()
        self.counts["forwarded"] += 1
        answered = False
        try:
            with self._upstream() as upstream:
                upstream.sendall(request)
                found = _recv_head(upstream, MAX_RESPONSE_HEAD)
                if found is None or not found[0].startswith(b"HTTP/1."):
                    self.counts["upstream_failed"] += 1
                    return
                answered = True
                head, rest = found
                self._read_status(head)
                conn.sendall(_response_head(head) + rest)
                sent = len(rest)
                while sent < MAX_RESPONSE:
                    chunk = upstream.recv(65536)
                    if not chunk:
                        return
                    conn.sendall(chunk[:MAX_RESPONSE - sent])
                    sent += len(chunk)
        except OSError:
            if not answered:
                self.counts["upstream_failed"] += 1

    def summary(self) -> str:
        counts = self.counts
        refused = counts["refused"]
        line = (f"cache: proxy own_checks={counts['own_checks']} key_checks={counts['key_checks']} connects={counts['connects']} "
                f"forwarded={counts['forwarded']} buster_added={counts['buster_added']} "
                f"buster_kept={counts['buster_kept']} refused={sum(refused.values())} "
                f"upstream_failed={counts['upstream_failed']}")
        return line + "".join(f" refused_{reason}={refused[reason]}" for reason in sorted(refused))

    def report_counts(self, whole: bool = True) -> dict[str, Any]:
        """What the report carries to the records, and, but for the origin, what a stopped run does (not `whole`): over https the
        origin reached, since the report names WCVS's own http URL; requests forwarded, those the target did not answer,
        and refusals under every reason, 0 or more; and what the target refused, by status, when it did."""
        refused, blocks = self.counts["refused"], self.counts["blocks"]
        own = sum(n for code, n in blocks.items() if code != "401" and int(code) not in GATEWAY)
        return {**({"url": self.call.origin} if self.call.scheme == "https" and whole else {}), "forwarded": self.counts["forwarded"], "upstream_failed": self.counts["upstream_failed"],
                "refused": {reason: refused.get(reason, 0) for reason in REASONS},
                **({"target": {"refused": dict(sorted(blocks.items())), "blocked": own == self.counts["forwarded"] - self.counts["upstream_failed"]}} if blocks else {})}


def deceive(proxy: Proxy) -> dict[str, Any]:
    """What Knight's own deception check saw, with the origin it asked. At a low rate it asks for fewer paths at once, so that none waits
    much longer than KEY_GAP to be asked for again."""
    at_once = min(deception.AT_ONCE, max(1, int(proxy.call.rate * KEY_GAP)))
    word = deception.drawn()

    def begins() -> None:
        # Before the first path is asked for, so a call that is killed in the check has said it too.
        sys.stderr.write(f"cache: made-up paths are asked for, each beginning with /{word}\n")
        sys.stderr.flush()

    return {"url": proxy.call.origin, **deception.check(proxy.ask, word, KEY_GAP, BLOCKS, at_once, begins)}


def key_check(proxy: Proxy, a: str, b: str) -> bool:
    """Whether the cache keys knightcb: A is a miss, then a hit, and B is a miss."""
    first = proxy.probe(a)
    if first is None or hit(first):
        return False
    time.sleep(KEY_GAP)
    second = proxy.probe(a)
    if second is None or not hit(second):
        return False
    other = proxy.probe(b)
    return other is not None and not hit(other)


class Progress:
    """How far WCVS came, read from what it prints as it prints it, for a run that is stopped before its report.

    What it prints can hold the target's text, a style sheet's address or a piece of the page at the start of a line. So a technique has begun
    only when its heading stands between two lines of dashes and comes after the last one that began: the order is WCVS's own and it
    never goes back. A line of the form CONFIRMED is one poisoning of the technique that is running: a count alone, since a page could
    hold those words too. No text of any line is kept."""

    def __init__(self) -> None:
        self.confirmed: dict[str, int] = {}  # each technique that began, in order, with its count
        self._line = bytearray()
        self._dashed = False
        self._named: str | None = None

    def feed(self, data: bytes) -> None:
        for n, part in enumerate(data.split(b"\n")):
            if n:
                self._read(bytes(self._line).removesuffix(b"\r"))
                self._line.clear()
            self._line += part[:MAX_LINE - len(self._line)]

    def _read(self, line: bytes) -> None:
        dashes = line == DASHES
        if self._named is not None and dashes:
            self.confirmed[self._named] = 0
            self._named, self._dashed = None, False
            return
        ahead = list(HEADINGS)[list(HEADINGS).index(next(reversed(self.confirmed))) + 1:] if self.confirmed else list(HEADINGS)
        self._named = next((word for word in ahead if self._dashed and line == f"| {HEADINGS[word]}".encode("ascii")), None)
        self._dashed = dashes
        if CONFIRMED.fullmatch(line) is not None and self.confirmed:
            self.confirmed[next(reversed(self.confirmed))] += 1


def _answered(forwarded: int, failed: int) -> None:
    """Refused for a run whose proxy forwarded no request, or whose target left every one it forwarded unanswered."""
    if forwarded < 1:
        raise Refused("the proxy forwarded no request")
    if forwarded - failed < 1:
        raise Refused("no request the proxy forwarded got a reply from the target")


def read_report(call: Call, forwarded: int, failed: int) -> bytes:
    """The bytes of the one finished report WCVS left of this call's URL, or Refused. A run whose proxy forwarded no
    request, or whose target left every one it forwarded unanswered (`failed` of `forwarded`), tested nothing."""
    names = [name for name in os.listdir(OUT) if REPORT_NAME.fullmatch(name)]
    if len(names) != 1:
        raise Refused("wcvs did not leave exactly one report")
    path = os.path.join(OUT, names[0])
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode):
        raise Refused("wcvs did not leave exactly one report")
    if info.st_size > MAX_REPORT:
        raise Refused(f"the report is larger than {MAX_REPORT} bytes")
    with open(path, "rb") as handle:
        data = handle.read(MAX_REPORT + 1)
    if len(data) > MAX_REPORT:
        raise Refused(f"the report is larger than {MAX_REPORT} bytes")
    try:
        doc = json.loads(data.decode("utf-8"))
    except ValueError:
        raise Refused("the report is not one JSON object") from None
    if type(doc) is not dict:
        raise Refused("the report is not one JSON object")
    if OWN_KEY in doc:
        raise Refused("the report already holds what Knight's own check saw")
    if PROXY_KEY in doc:
        raise Refused("the report already holds the proxy's counts")
    if RUN_KEY in doc:
        raise Refused("the report already holds Knight's word on the run")
    duration = doc.get("duration")
    if type(duration) is not str or duration == NOT_FINISHED or not GO_DURATION.fullmatch(duration):
        raise Refused("the report is of a scan that did not finish")
    sites = doc.get("websites")
    if type(sites) is not list or len(sites) != 1 or type(sites[0]) is not dict or sites[0].get("url") != call.url:
        raise Refused("the report is not of the one URL this call names")
    if sites[0].get("cacheBusterFound") is not True or sites[0].get("cacheBuster") != BUSTER:
        raise Refused("wcvs did not test with the knightcb cache buster")
    _answered(forwarded, failed)
    return data


def with_counts(data: bytes, counts: dict[str, Any], own: dict[str, Any]) -> bytes:
    """The report's bytes with two keys put first, OWN_KEY, what the deception check saw, and PROXY_KEY, the proxy's counts.

    read_report proved the report one JSON object with a websites key and neither key, so past any leading white
    space it starts with an opening brace and holds a key after it; every byte after the brace is kept as WCVS wrote it.
    What goes in is closed words, whole numbers, the call's origin and the word this run drew, so it quotes nothing of the target.
    """
    body = data.lstrip(b" \t\r\n")
    head = json.dumps({OWN_KEY: own, PROXY_KEY: counts}, separators=(",", ":")).encode("ascii")
    return head[:-1] + b"," + body[1:]


def run(call: Call, proxy: Proxy, own: dict[str, Any], deadline: float) -> tuple[bytes, bool]:
    """Run WCVS through the started proxy until `deadline`: what to print, `own` with it, and whether the clock stopped it. Refused for a run that
    tested nothing or left no report it can vouch for, and Fault when a certificate ended the call."""
    try:
        os.mkdir(OUT, 0o700)
    except OSError:
        raise Refused("the report folder could not be made") from None
    proxy.set_apart()
    port = proxy.start()
    try:
        proc = subprocess.Popen(command(call, port), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, env={"PATH": "/usr/local/bin:/usr/bin:/bin", "NO_COLOR": "1"},
                                close_fds=True)
    except OSError:
        proxy.stop()
        raise Refused("wcvs could not be started") from None
    assert proc.stdout is not None
    progress, stopped = Progress(), False

    def listen(printed: int) -> None:
        # Always read to its end, so WCVS never waits on a full pipe.
        while data := os.read(printed, 65536):
            progress.feed(data)

    listener = threading.Thread(target=listen, args=(proc.stdout.fileno(),), daemon=True)
    listener.start()
    try:
        # WCVS's exit status is never read: it exits 1 on a fatal error, after it may have written a report of a scan
        # that did not finish, and 0 or 1 alike after one that did.
        while proc.poll() is None:
            left = deadline - time.monotonic()
            if left <= 0 or proxy.fault is not None:
                stopped = True
                proc.kill()
                proc.wait()
                break
            try:
                proc.wait(timeout=min(left, LOOK_SECONDS))
            except subprocess.TimeoutExpired:
                pass
    finally:
        listener.join()
        proc.stdout.close()
        proxy.stop()
    if proxy.fault is not None:
        raise Fault(proxy.fault, proxy.opened)
    forwarded, failed = proxy.counts["forwarded"], proxy.counts["upstream_failed"]
    if not stopped:
        return with_counts(read_report(call, forwarded, failed), proxy.report_counts(), own), False
    _answered(forwarded, failed)
    said = {OWN_KEY: own, PROXY_KEY: proxy.report_counts(whole=False), RUN_KEY: {"began": list(progress.confirmed), "confirmed": progress.confirmed}}
    return json.dumps(said, separators=(",", ":")).encode("ascii") + b"\n", True


def _print(out: bytes, lines: list[str]) -> int:
    sys.stderr.write("".join(f"{line}\n" for line in lines))
    sys.stderr.flush()
    sys.stdout.buffer.write(out)
    sys.stdout.buffer.flush()
    return 0


def main(argv: list[str]) -> int:
    try:
        call = parse_flags(argv)
        a, b = key_busters()
        try:
            proxy = Proxy(call, avoid={a, b})
        except OSError:
            raise Refused("the trust list could not be read") from None
    except Refused as exc:
        sys.stderr.write(f"cache: {exc}\n")
        sys.stderr.flush()
        return FAILED
    deadline = time.monotonic() + WALL_SECONDS
    own = deceive(proxy)
    keyed = proxy.fault is None and key_check(proxy, a, b)
    try:
        if proxy.fault is not None:
            raise Fault(proxy.fault, proxy.opened)
        if not keyed and "forms" in own:  # also when it could judge none, since the record then names the word the paths begin with
            seen = {OWN_KEY: own, PROXY_KEY: proxy.report_counts(whole=False), RUN_KEY: {"no_key": True}}
            return _print(json.dumps(seen, separators=(",", ":")).encode("ascii") + b"\n", [proxy.summary(), NO_KEY])
        if not keyed:
            sys.stderr.write((NO_TLS if call.scheme == "https" and not proxy.opened else NO_KEY) + "\n")
            sys.stderr.flush()
            return FAILED
        out, stopped = run(call, proxy, own, deadline)
    except Fault as fault:
        refused = {RUN_KEY: {"refused": fault.word, "opened": fault.opened}}
        return _print(json.dumps(refused, separators=(",", ":")).encode("ascii") + b"\n", [proxy.summary()])
    except Refused as exc:
        sys.stderr.write(f"{proxy.summary()}\ncache: {exc}\n")
        sys.stderr.flush()
        return FAILED
    return _print(out, [proxy.summary(), *([f"cache: wcvs ran past {WALL_SECONDS} seconds and was stopped"] if stopped else [])])


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
