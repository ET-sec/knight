#!/usr/local/bin/python
"""The staging lab profile's front end: an edge proxy, a cache and an origin, one script in three roles.

The first argument names the role. Each role listens on the one internal lab network under its own alias, and each
sends on to the next alone, at the fixed name and port UPSTREAM gives: the edge to the cache, the cache to the origin.
No name or address ever comes from a request.

- edge, at edge.lab.test, is the front end smugglex and the web cache scanner are pointed at. On WEAK_PORT it reads a
  request's body by Content-Length alone, ignores Transfer-Encoding, and sends the request's own bytes to the cache on
  a pooled keep-alive connection, which a later request from any client takes again once it is free. The cache reads
  Transfer-Encoding: chunked before Content-Length, so the bytes a request carries after its last chunk become the
  head of the next request on that connection, whoever sends it: the planted CL.TE disagreement. A request never waits
  on a connection in use, so a probe the cache is still reading holds no other client's request. On CLEAN_PORT it
  answers 400 to a request that carries both headers or a Transfer-Encoding other than exactly chunked, reads a
  chunked body itself, and sends each request on a fresh connection that closes after the reply, so nothing is left
  over. On CHANGING_PORT it does the same for another site (SITE_HEADER, which it sets itself and takes from no client). When `knight lab up --https` wrote its pairs, it answers over TLS too, on HTTPS_PORTS, each as WEAK_PORT does, in
  front of the same cache and origin and on the same pool: under a certificate for its own name, for another lab name, and
  for its own name by an authority nothing trusts.
  Four more ports hold one planted fault each. The first three send a request's own bytes to a port of the cache that reads its
  body in another way, each on a connection of its own, so what is left over reaches no other client: on CHUNKS_PORT the edge
  reads the chunks and the cache the length (TE.CL); on TWICE_PORT the edge reads the length once a request has two
  Transfer-Encoding lines, and the cache the chunks if either line says so (TE.TE); on LENGTHS_PORT the edge takes the first of
  several Content-Length lines and the cache the last. On LEAKY_PORT it serves a third site through a cache of its own.
- cache, at cache.lab.test, keeps the replies to GET in memory only, keyed on the Host header, the path and the whole
  query string, for CACHE_SECONDS each and at most CACHE_ENTRIES of them, empty at start, and marks every reply
  X-Cache: hit or miss. It keeps a reply the origin marks public, and any reply on a path that ends in a STATIC suffix,
  whatever the origin says. A reply that names headers in Vary is kept for those headers' values alone. The cache of the third
  site leaves out of its key the cookies, a request's body, the UNKEYED_NAMES, a name written with percent signs and every
  repeat of a name, splits a query on & alone, and keeps an answer with status 400 too: one fault for each technique of the web cache
  scanner (LEAKS).
- origin, at origin.lab.test, answers the pages. / is public and writes the X-Forwarded-Host header into its link, the
  one planted case the web cache scanner's profile reaches, since it tests / alone. /poison/ writes the X-Forwarded-Host header, which no cache key
  holds, into a link on a public page; /clean/ ignores the header; /vary/ writes it too and answers Vary:
  X-Forwarded-Host. /account/ and every path under it answer the same private account page with Cache-Control:
  no-store, so the cache keeps it at /account/x.css by the suffix alone: the planted deception. The other site has one page, its
  front page, and answers every path with it: no-store, with a token drawn for each answer. The cache keeps it too under any path
  that ends like a file, the deception Knight's own check finds at / (DECEPTION). The third site has one public front page, which
  sets a cookie and writes into itself that cookie, the X-Forwarded-Port header and the parameters PAGE_NAMES and UNKEYED_NAMES,
  read from the query, split on & and on ;, and from the body of any request, the last of two equal names winning. It refuses a request of more than LEAKY_LINES header lines.

lab/answers/staging.yaml names what each tool must report here (SMUGGLING, CACHE_CASES and DECEPTION below). Every read is bounded:
a request or reply head by HEADER_CAP, a body by BODY_CAP, a socket read by READ_TIMEOUT from a client and by
UPSTREAM_TIMEOUT from the next role. It keeps nothing on disk and logs no request. Standard library only.
"""

from __future__ import annotations

import collections
import functools
import html
import os
import secrets
import select
import socket
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable
from typing import NamedTuple

# The roles in the order compose starts them, each under its alias on the lab network.
HOSTS = {"origin": "origin.lab.test", "cache": "cache.lab.test", "edge": "edge.lab.test"}
ROLES = tuple(HOSTS)
WEAK_PORT = 8080
CLEAN_PORT = 8081
CHANGING_PORT = 8082
CHUNKS_PORT = 8083
TWICE_PORT = 8084
LENGTHS_PORT = 8085
LEAKY_PORT = 8086
CACHE_PORT = 8080
ORIGIN_PORT = 8080
# The three ports whose edge and cache read one request's body in two ways: the edge's way, then the cache's (read_request).
# The cache's port for each follows CACHE_PORT in this order, and the third site's cache comes last.
APART = {CHUNKS_PORT: ("chunks", "weak"), TWICE_PORT: ("twice", "any"), LENGTHS_PORT: ("lengths", "last")}
CACHE_PORTS = tuple(range(CACHE_PORT, CACHE_PORT + len(APART) + 2))
PORTS = {"origin": (ORIGIN_PORT,), "cache": CACHE_PORTS, "edge": (WEAK_PORT, CLEAN_PORT, CHANGING_PORT, *APART, LEAKY_PORT)}
# The addresses each role sends on to, one for each port of the next.
UPSTREAM = {"origin": (), "cache": ((HOSTS["origin"], ORIGIN_PORT),),
            "edge": tuple((HOSTS["cache"], port) for port in CACHE_PORTS)}
# The lab's https (src/knight/lab.py EDGE_PORTS, held equal by a test): the https volume's mount, and the port the edge serves
# each of its pairs on, each read only at start. With no pair there it serves http alone.
HTTPS_DIR = "/run/https"
HTTPS_PORTS = {"edge": 8443, "edge-name": 8444, "edge-untrusted": 8446}
# What a client that checks the certificate against the lab's own authority must end each https port's call with, or None for the
# one it goes through (lab/answers/staging.yaml).
CERTIFICATES = {8443: None, 8444: "cert_name", 8446: "cert_untrusted"}
HEADER_CAP = 8 * 1024
HEADER_LINES = 100
BODY_CAP = 64 * 1024
READ_TIMEOUT = 15.0
UPSTREAM_TIMEOUT = 20.0
# A connection that ends is drained for at most this long, so a refused request's unread bytes do not reset the reply.
LINGER_SECONDS = 1.0
# The weak edge's idle connections to the cache: at most this many wait to be taken again; one more is closed.
POOL_IDLE = 8
CACHE_SECONDS = 30
CACHE_ENTRIES = 256
UNKEYED = "X-Forwarded-Host"
# The header by which the edge tells the origin which site a request is for, and its one value.
SITE_HEADER, CHANGING, LEAKY = "X-Lab-Site", "changing", "leaky"
# The third site: its cookie, the parameters it writes into its page, those its cache leaves out of the key, and the most header
# lines of a request it takes. The names a site's own marketing links carry are the ones real caches leave out.
LEAKY_COOKIE, LEAKY_LINES = "theme", 40
PAGE_NAMES = ("q", "lang", "id", "page")
UNKEYED_NAMES = ("utm_source", "utm_medium", "utm_campaign", "gclid", "fbclid")
STATIC = (".css", ".js", ".png", ".svg", ".ico")
ACCOUNT = "Signed in as lab-user. Saved address: 1 Lab Street, Testville."
# The planted cases, which lab/answers/staging.yaml lists and tests/test_lab.py ties to it: on each edge port, the
# smuggling finding smugglex must give, and the cache finding the web cache scanner must give at /, the one URL its
# profile reaches. /poison/, /clean/, /vary/ and the deception at /account/x.css stay as pages, held by unit tests,
# and are out of the key: the profile has no path input, and a signed path input is not built now.
SMUGGLING = {WEAK_PORT: "CL.TE", CLEAN_PORT: "none", CHUNKS_PORT: "TE.CL", TWICE_PORT: "TE.TE", LENGTHS_PORT: "CL.CL"}
CACHE_CASES = {"/": "unkeyed header"}
# The fault at / of LEAKY_PORT for each technique of the web cache scanner, by the technique's own word.
LEAKS = {"cookies": "a cookie outside the key", "forwarding": "X-Forwarded-Port outside the key", "dos": "a refusal that is kept",
         "parameters": "a parameter outside the key", "fatget": "a body outside the key", "cloaking": "a semicolon the cache does not split at",
         "pollution": "a repeated name of which the cache keys the first", "encoding": "a percent-written name outside the key"}
# What Knight's own cache deception check must say at / of the port, and why it asks for nothing on the others: their front page is kept.
DECEPTION = {WEAK_PORT: "page_kept", CLEAN_PORT: "page_kept", CHANGING_PORT: "found", CHUNKS_PORT: "page_kept",
             TWICE_PORT: "page_kept", LENGTHS_PORT: "page_kept", LEAKY_PORT: "page_kept"}
# Headers that belong to one connection: never sent on, and set afresh by the role that writes.
HOP = frozenset({"connection", "keep-alive", "proxy-connection", "transfer-encoding", "te", "trailer", "upgrade",
                 "content-length"})
REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 413: "Content Too Large",
           431: "Request Header Fields Too Large", 502: "Bad Gateway", 504: "Gateway Timeout"}
HEX = frozenset(b"0123456789abcdefABCDEF")
METHOD = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")

Headers = list[tuple[str, str]]


class HttpError(Exception):
    """A request this role refuses with `status`, after which the connection closes."""

    def __init__(self, status: int, why: str) -> None:
        super().__init__(why)
        self.status = status


def _first(headers: Headers, name: str) -> str | None:
    name = name.lower()
    return next((value for key, value in headers if key.lower() == name), None)


class Request(NamedTuple):
    method: str
    target: str
    headers: Headers
    body: bytes = b""
    version: str = "HTTP/1.1"
    # The head's own bytes as read, which the weak edge sends on unchanged.
    head: bytes = b""

    def header(self, name: str) -> str | None:
        return _first(self.headers, name)


class Reply(NamedTuple):
    status: int
    headers: Headers
    body: bytes = b""

    def header(self, name: str) -> str | None:
        return _first(self.headers, name)


def _header_lines(lines: list[bytes]) -> Headers:
    if len(lines) > HEADER_LINES:
        raise HttpError(431, "too many header lines")
    headers = []
    for line in lines:
        if line[:1] in (b" ", b"\t"):
            raise HttpError(400, "a folded header line")
        name, sep, value = line.decode("latin-1").partition(":")
        if not sep or not name or any(c in name for c in " \t"):
            raise HttpError(400, "a malformed header line")
        headers.append((name, value.strip(" \t")))
    return headers


def _read_lines(rfile, first: bool) -> tuple[list[bytes], bytes] | None:
    """The lines of one head up to its blank line, and its bytes; None when the stream ends before any. With `first`,
    blank lines before the first line are skipped, as a server may (RFC 9112, section 2.2)."""
    raw, lines, taken = bytearray(), [], 0
    while True:
        line = rfile.readline(HEADER_CAP + 1)
        taken += len(line)
        if taken > HEADER_CAP:
            raise HttpError(431, "the head is too large")
        if not line:
            if not lines:
                return None
            raise HttpError(400, "the head ended early")
        if line in (b"\r\n", b"\n"):
            if not lines and first:
                continue
            raw += line
            return lines, bytes(raw)
        raw += line
        lines.append(line.rstrip(b"\r\n"))


def content_length(headers: Headers) -> int | None:
    values = [value for name, value in headers if name.lower() == "content-length"]
    if not values:
        return None
    if len(set(values)) != 1 or not values[0].isascii() or not values[0].isdigit() or len(values[0]) > 12:
        raise HttpError(400, "a malformed Content-Length")
    if int(values[0]) > BODY_CAP:
        raise HttpError(413, "the body is too large")
    return int(values[0])


def transfer_encoding(headers: Headers) -> str | None:
    values = [value for name, value in headers if name.lower() == "transfer-encoding"]
    return ", ".join(values) if values else None


def read_exact(rfile, size: int) -> bytes:
    data = rfile.read(size) if size else b""
    if len(data) != size:
        raise HttpError(400, "the body ended early")
    return data


def read_chunked(rfile) -> bytes:
    body = bytearray()
    while True:
        line = rfile.readline(64)
        size = line.split(b";", 1)[0].strip()
        if not line.endswith(b"\n") or not size or len(size) > 8 or not set(size) <= HEX:
            raise HttpError(400, "a malformed chunk size")
        if int(size, 16) == 0:
            break
        if len(body) + int(size, 16) > BODY_CAP:
            raise HttpError(413, "the body is too large")
        body += read_exact(rfile, int(size, 16))
        if rfile.readline(3) not in (b"\r\n", b"\n"):
            raise HttpError(400, "a chunk does not end where its size says")
    taken = 0
    while (line := rfile.readline(HEADER_CAP + 1)) not in (b"\r\n", b"\n"):
        taken += len(line)
        if not line:
            raise HttpError(400, "the trailer ended early")
        if taken > HEADER_CAP:
            raise HttpError(431, "the trailer is too large")
    return bytes(body)


def lengths(headers: Headers) -> list[int]:
    """The value of every Content-Length line, each held to content_length's rules alone and not to the others."""
    found = [content_length([(name, value)]) for name, value in headers if name.lower() == "content-length"]
    return [size for size in found if size is not None]


class _Kept:
    """`rfile`, with every byte read from it kept in `raw`."""

    def __init__(self, rfile) -> None:
        self.rfile, self.raw = rfile, bytearray()

    def readline(self, size: int) -> bytes:
        line = self.rfile.readline(size)
        self.raw += line
        return line

    def read(self, size: int) -> bytes:
        data = self.rfile.read(size)
        self.raw += data
        return data


def _body_apart(rfile, mode: str, headers: Headers) -> bytes:
    """A body's own bytes as one side of APART reads them, where the other side reads the same request in another way."""
    said, coded = lengths(headers), [value.strip().lower() for name, value in headers if name.lower() == "transfer-encoding"]
    kept = _Kept(rfile)
    if mode in ("lengths", "last"):
        if coded:
            raise HttpError(400, "Transfer-Encoding is refused here")
        return read_exact(rfile, (said[0] if mode == "lengths" else said[-1]) if said else 0)
    if len(set(said)) > 1:
        raise HttpError(400, "two Content-Length lines that differ")
    if mode == "twice" and len(coded) == 1 and said:
        raise HttpError(400, "one Transfer-Encoding is refused beside Content-Length")
    if not coded or (mode == "twice" and len(coded) > 1):
        return read_exact(rfile, said[0] if said else 0)
    if "chunked" not in (coded if mode == "any" else [", ".join(coded)]):
        raise HttpError(400, "a Transfer-Encoding other than chunked")
    read_chunked(kept)
    return bytes(kept.raw)


def read_request(rfile, mode: str) -> Request | None:
    """One request from `rfile`, or None when the stream ends first. `mode` is how the body is read: weak, by
    Content-Length alone; clean, refusing Content-Length beside Transfer-Encoding and any Transfer-Encoding but exactly
    chunked; first, by Transfer-Encoding: chunked before Content-Length, as the cache and the origin read it; or a word of
    APART, which keeps the body's bytes as they came: chunks, by the chunks where there are any; twice, by Content-Length once
    there are two Transfer-Encoding lines; any, by the chunks if one line says chunked; lengths and last, by the first and by the
    last Content-Length line."""
    found = _read_lines(rfile, first=True)
    if found is None:
        return None
    lines, raw = found
    words = lines[0].decode("latin-1").split(" ")
    if len(words) != 3 or not words[0] or not set(words[0]) <= METHOD or len(words[0]) > 16:
        raise HttpError(400, "a malformed request line")
    method, target, version = words
    if not target.startswith("/") or version not in ("HTTP/1.1", "HTTP/1.0"):
        raise HttpError(400, "a malformed request line")
    headers = _header_lines(lines[1:])
    if mode in ("chunks", "twice", "any", "lengths", "last"):
        return Request(method, target, headers, _body_apart(rfile, mode, headers), version, raw)
    length, coding = content_length(headers), transfer_encoding(headers)
    if mode == "weak":
        body = read_exact(rfile, length or 0)
    elif mode == "clean" and coding is not None and (length is not None or coding != "chunked"):
        raise HttpError(400, "Transfer-Encoding is refused beside Content-Length or as anything but chunked")
    elif coding is not None:
        if coding.lower() != "chunked":
            raise HttpError(400, "a Transfer-Encoding other than chunked")
        body = read_chunked(rfile)
    else:
        body = read_exact(rfile, length or 0)
    return Request(method, target, headers, body, version, raw)


def read_reply(rfile, head_only: bool) -> tuple[Reply, bool]:
    """One reply from the next role and whether it closes its connection after it."""
    found = _read_lines(rfile, first=False)
    if found is None:
        raise HttpError(502, "the next role closed the connection")
    lines, _ = found
    words = lines[0].decode("latin-1").split(" ", 2)
    if len(words) < 2 or not words[0].startswith("HTTP/1.") or not words[1].isdigit() or not 100 <= int(words[1]) <= 599:
        raise HttpError(502, "a malformed status line")
    headers = _header_lines(lines[1:])
    length = content_length(headers)
    if length is None:
        raise HttpError(502, "a reply with no Content-Length")
    body = b"" if head_only else read_exact(rfile, length)
    close = "close" in (_first(headers, "Connection") or "").lower()
    return Reply(int(words[1]), [(n, v) for n, v in headers if n.lower() not in HOP], body), close


def request_bytes(request: Request, close: bool) -> bytes:
    """The request written afresh: its own line and headers but the connection's, its body's length, and Connection."""
    lines = [f"{request.method} {request.target} {request.version}"]
    lines += [f"{name}: {value}" for name, value in request.headers if name.lower() not in HOP]
    lines += [f"Content-Length: {len(request.body)}", "Connection: close" if close else "Connection: keep-alive"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + request.body


def reply_bytes(reply: Reply, close: bool, head_only: bool = False) -> bytes:
    lines = [f"HTTP/1.1 {reply.status} {REASONS.get(reply.status, 'Status')}"]
    lines += [f"{name}: {value}" for name, value in reply.headers if name.lower() not in HOP]
    lines += [f"Content-Length: {len(reply.body)}", "Connection: close" if close else "Connection: keep-alive"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + (b"" if head_only else reply.body)


def wants_close(request: Request) -> bool:
    said = (request.header("Connection") or "").lower()
    return "close" in said or (request.version == "HTTP/1.0" and "keep-alive" not in said)


def _page(status: int, title: str, body: str, *headers: tuple[str, str]) -> Reply:
    text = f"<!doctype html>\n<html><head><title>{title}</title></head><body>\n{body}\n</body></html>\n"
    return Reply(status, [("Content-Type", "text/html; charset=utf-8"), *headers], text.encode())


def _link(host: str) -> str:
    return f'<link rel="stylesheet" href="http://{html.escape(host, quote=True)}/static/site.css">'


def _leaky(request: Request) -> Reply:
    """The third site's one page (LEAKS): it trusts what its cache leaves out of the key."""
    public = ("Cache-Control", "public, max-age=30")
    if len(request.headers) > LEAKY_LINES:
        return _page(400, "too many headers", "<p>This site takes fewer header lines.</p>", public)
    text = "&".join((request.target.partition("?")[2], request.body.decode("latin-1"))).replace(";", "&")
    given = dict(urllib.parse.parse_qsl(text, keep_blank_values=True, max_num_fields=256))
    cookies = dict(part.strip().partition("=")[::2] for part in (request.header("Cookie") or "").split(";"))
    port = request.header("X-Forwarded-Port") or ""
    said = [(name, given[name]) for name in (*PAGE_NAMES, *UNKEYED_NAMES) if name in given]
    said += [(LEAKY_COOKIE, cookies.get(LEAKY_COOKIE, "plain"))]
    rows = "".join(f"<li>{name}: {html.escape(value, quote=True)}</li>\n" for name, value in said)
    # A number alone, as a real site reads it, so the page shows the header the forwarding technique sends and no word of another.
    link = _link(f"{HOSTS['edge']}:{port}" if port.isascii() and port.isdigit() and len(port) <= 5 else HOSTS["edge"])
    return _page(200, "leaky", f"{link}\n<ul>\n{rows}</ul>", public, ("Set-Cookie", f"{LEAKY_COOKIE}=plain; Path=/"))


def origin(request: Request) -> Reply:
    """The origin's answer to any method: the pages the module docstring lists, and 404 elsewhere."""
    path = request.target.split("?", 1)[0]
    public = ("Cache-Control", "public, max-age=30")
    if request.header(SITE_HEADER) == CHANGING:
        words = "".join(f"<li>Notice {n}: the lab changes nothing on this page but its token.</li>\n" for n in range(1, 9))
        return _page(200, "changing", f"<h1>A page that is never the same</h1>\n<ul>\n{words}</ul>\n<p>token {secrets.token_hex(16)}</p>",
                     ("Cache-Control", "no-store"))
    if request.header(SITE_HEADER) == LEAKY and path == "/":
        try:
            return _leaky(request)
        except ValueError:
            return _error(400, "too many parameters")
    if path == "/poison/":
        return _page(200, "poison", _link(request.header(UNKEYED) or HOSTS["edge"]), public)
    if path == "/clean/":
        return _page(200, "clean", _link(HOSTS["edge"]), public)
    if path == "/vary/":
        return _page(200, "vary", _link(request.header(UNKEYED) or HOSTS["edge"]), public, ("Vary", UNKEYED))
    if path == "/account" or path.startswith("/account/"):
        return _page(200, "account", f"<p>{ACCOUNT}</p>", ("Cache-Control", "no-store, private"))
    if path == "/":
        # The one URL the cache scanner's profile tests (containers/wcvs/cache.py runs it on / alone): public, so the key check
        # sees a hit on its own knightcb value, and it writes the unkeyed header as /poison/ does.
        links = "".join(f'<a href="{name}">{name}</a>\n' for name in ("/poison/", "/clean/", "/vary/", "/account/"))
        return _page(200, "staging", _link(request.header(UNKEYED) or HOSTS["edge"]) + "\n" + links, public)
    return _page(404, "not found", f"<p>no page at {html.escape(path)}</p>", ("Cache-Control", "no-store"))


def _error(status: int, why: str) -> Reply:
    return Reply(status, [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")], f"{why}\n".encode())


def _marked(reply: Reply, word: str) -> Reply:
    return Reply(reply.status, [(n, v) for n, v in reply.headers if n.lower() != "x-cache"] + [("X-Cache", word)], reply.body)


class Entry(NamedTuple):
    reply: Reply
    expires: float
    # Each header the origin's Vary names, with this request's value of it: the entry answers only those values.
    vary: tuple[tuple[str, str], ...]


def leaky_key(query: str) -> str:
    """What the third site's cache keys of a query (LEAKS): split on & alone, the first of each name, and neither a name of
    UNKEYED_NAMES nor one written with percent signs."""
    kept: dict[str, str] = {}
    for part in query.split("&"):
        name = part.partition("=")[0]
        if name not in UNKEYED_NAMES and "%" not in name:
            kept.setdefault(name, part)
    return "&".join(kept.values())


class Cache:
    """The cache's store and its answer to one request; `fetch` asks the origin. `leaky` is the third site's."""

    def __init__(self, fetch: Callable[[Request], Reply], clock: Callable[[], float] = time.monotonic, leaky: bool = False) -> None:
        self.fetch, self.clock, self.leaky = fetch, clock, leaky
        self.entries: collections.OrderedDict[tuple[str, str, str], Entry] = collections.OrderedDict()
        self.lock = threading.Lock()

    def __len__(self) -> int:
        return len(self.entries)

    def answer(self, request: Request) -> Reply:
        if request.method != "GET":
            return _marked(self.fetch(request), "miss")
        path, mark, query = request.target.partition("?")
        key = ((request.header("Host") or "").lower(), path, mark + (leaky_key(query) if self.leaky else query))
        with self.lock:
            entry = self.entries.get(key)
            if entry is not None and entry.expires <= self.clock():
                del self.entries[key]
                entry = None
            if entry is not None and all((request.header(name) or "") == value for name, value in entry.vary):
                return _marked(entry.reply, "hit")
        reply = self.fetch(request)
        vary = self._kept(path, reply, (200, 400) if self.leaky else (200,))
        if vary is not None:
            with self.lock:
                now = self.clock()
                self.entries.pop(key, None)
                for old in [k for k, e in self.entries.items() if e.expires <= now]:
                    del self.entries[old]
                while len(self.entries) >= CACHE_ENTRIES:
                    self.entries.popitem(last=False)
                self.entries[key] = Entry(reply, now + CACHE_SECONDS, tuple((name, request.header(name) or "") for name in vary))
        return _marked(reply, "miss")

    @staticmethod
    def _kept(path: str, reply: Reply, statuses: tuple[int, ...]) -> list[str] | None:
        """The Vary names a reply is kept under, or None when it is not kept."""
        control = (reply.header("Cache-Control") or "").lower()
        if reply.status not in statuses or len(reply.body) > BODY_CAP:
            return None
        if not path.lower().endswith(STATIC) and "public" not in control:
            return None
        names = [name.strip() for name in (reply.header("Vary") or "").split(",") if name.strip()]
        return None if "*" in names else names

    def serve(self, rfile, wfile, mode: str = "first") -> bool:
        request = read_request(rfile, mode)
        if request is None:
            return False
        close = wants_close(request)
        wfile.write(reply_bytes(self.answer(request), close, request.method == "HEAD"))
        return not close


def _exchange(upstream: tuple[str, int], data: bytes, head_only: bool) -> Reply:
    """Send `data` on a fresh connection to the next role and read its one reply; a failure is the role's own 502 or 504."""
    try:
        with socket.create_connection(upstream, timeout=UPSTREAM_TIMEOUT) as conn, conn.makefile("rb") as rfile:
            conn.sendall(data)
            return read_reply(rfile, head_only)[0]
    except TimeoutError:
        return _error(504, "the next role did not answer in time")
    except (OSError, HttpError):
        return _error(502, "the next role gave no reply")


def upstream_fetch(upstream: tuple[str, int]) -> Callable[[Request], Reply]:
    def fetch(request: Request) -> Reply:
        return _exchange(upstream, request_bytes(request, close=True), request.method == "HEAD")
    return fetch


def serve_origin(rfile, wfile) -> bool:
    request = read_request(rfile, "first")
    if request is None:
        return False
    close = wants_close(request)
    wfile.write(reply_bytes(origin(request), close, request.method == "HEAD"))
    return not close


class Edge:
    """The edge's ports: weak on a pool of keep-alive connections to the cache, every other on a fresh one per request.
    `upstream` holds the cache's addresses in the order of CACHE_PORTS.

    The weak port takes the idle connection given back last, or opens one when none is idle, and gives it back after a
    reply that leaves it open. So a request that takes a connection after a smuggled request reads the bytes that
    request left on it, whoever sends it: the planted CL.TE. A connection in use is no other request's to wait on: a
    probe that leaves the cache waiting for the rest of a chunk holds its own connection alone, and a request from
    another client connection takes another (one lock held across the whole round trip made a scanner's
    control requests wait behind its attack, so they looked as slow as it). The lock guards the idle list alone.
    """

    def __init__(self, upstream: tuple[tuple[str, int], ...]) -> None:
        self.upstream, self.others = upstream[0], upstream[1:]
        self.idle: list[tuple[socket.socket, object]] = []
        self.lock = threading.Lock()

    @staticmethod
    def _close(pair: tuple[socket.socket, object]) -> None:
        conn, rfile = pair
        for one in (rfile, conn):
            try:
                one.close()
            except OSError:
                pass

    def _take(self) -> tuple[socket.socket, object]:
        """The idle connection given back last, passing over one the cache has closed or written to unasked, or a new
        one when none is idle."""
        with self.lock:
            while self.idle:
                pair = self.idle.pop()
                if not select.select([pair[0]], [], [], 0)[0]:
                    return pair
                self._close(pair)
        conn = socket.create_connection(self.upstream, timeout=UPSTREAM_TIMEOUT)
        return conn, conn.makefile("rb")

    def _give_back(self, pair: tuple[socket.socket, object]) -> None:
        """Keep `pair` for the next request, or close it when POOL_IDLE connections already wait."""
        with self.lock:
            if len(self.idle) < POOL_IDLE:
                self.idle.append(pair)
                return
        self._close(pair)

    def _pooled(self, data: bytes, head_only: bool) -> Reply:
        """Send `data` on a pooled connection and read the cache's one reply; a connection that failed is closed."""
        pair = None
        try:
            pair = self._take()
            conn, rfile = pair
            conn.sendall(data)
            reply, close = read_reply(rfile, head_only)
        except TimeoutError:
            if pair is not None:
                self._close(pair)
            return _error(504, "the cache did not answer in time")
        except (OSError, ValueError, HttpError):
            if pair is not None:
                self._close(pair)
            return _error(502, "the cache gave no reply")
        if close:
            self._close(pair)
        else:
            self._give_back(pair)
        return reply

    def _send(self, request: Request, reply: Reply, wfile) -> bool:
        close = wants_close(request) or reply.status in (502, 504)
        wfile.write(reply_bytes(reply, close, request.method == "HEAD"))
        return not close

    def weak(self, rfile, wfile) -> bool:
        request = read_request(rfile, "weak")
        if request is None:
            return False
        return self._send(request, self._pooled(request.head + request.body, request.method == "HEAD"), wfile)

    def clean(self, rfile, wfile) -> bool:
        request = read_request(rfile, "clean")
        if request is None:
            return False
        return self._send(request, _exchange(self.upstream, request_bytes(request, close=True), request.method == "HEAD"), wfile)

    def _site(self, rfile, wfile, site: str, upstream: tuple[str, int]) -> bool:
        request = read_request(rfile, "clean")
        if request is None:
            return False
        named = request._replace(headers=[(n, v) for n, v in request.headers if n.lower() != SITE_HEADER.lower()] + [(SITE_HEADER, site)])
        return self._send(request, _exchange(upstream, request_bytes(named, close=True), request.method == "HEAD"), wfile)

    def changing(self, rfile, wfile) -> bool:
        return self._site(rfile, wfile, CHANGING, self.upstream)

    def leaky(self, rfile, wfile) -> bool:
        return self._site(rfile, wfile, LEAKY, self.others[-1])

    def apart(self, port: int) -> Callable[..., bool]:
        """The answer of a port of APART: the request's own bytes go to the cache's port that reads them in the other way."""
        upstream = self.others[list(APART).index(port)]

        def one(rfile, wfile) -> bool:
            request = read_request(rfile, APART[port][0])
            if request is None:
                return False
            return self._send(request, _exchange(upstream, request.head + request.body, request.method == "HEAD"), wfile)
        return one


class Handler(socketserver.StreamRequestHandler):
    """One client connection: requests in turn until the client or the role ends it."""

    def setup(self) -> None:
        self.timeout = self.server.read_timeout
        super().setup()

    def handle(self) -> None:
        try:
            while self.server.one(self.rfile, self.wfile):
                pass
        except HttpError as refused:
            try:
                self.wfile.write(reply_bytes(_error(refused.status, str(refused)), close=True))
            except OSError:
                return
        except (OSError, ValueError):
            # A read that ran out of time or a connection the other side reset: nothing more is said on it.
            return

    def finish(self) -> None:
        try:
            super().finish()
        except OSError:
            pass
        # A lingering close: end the sending half, then read what the client still sends, a bounded amount for a
        # bounded time, so closing over unread bytes does not reset the connection before the client reads the reply.
        # Over TLS the close message goes first, so a client can tell this end from a cut, and what follows is read as it lies on
        # the wire.
        conn = self.connection
        try:
            conn.settimeout(LINGER_SECONDS)
            if isinstance(conn, ssl.SSLSocket):
                try:
                    conn.unwrap()
                except OSError:
                    pass
            socket.socket.shutdown(conn, socket.SHUT_WR)
            taken = 0
            while taken <= 2 * BODY_CAP and (chunk := socket.socket.recv(conn, 65536)):
                taken += len(chunk)
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], one: Callable[..., bool]) -> None:
        self.one, self.read_timeout = one, READ_TIMEOUT
        super().__init__(address, Handler)


class TLSServer(Server):
    """The same over TLS: a connection whose handshake does not end well is closed, and nothing is read or said on it."""

    def __init__(self, address: tuple[str, int], one: Callable[..., bool], context: ssl.SSLContext) -> None:
        self.context = context
        super().__init__(address, one)

    def finish_request(self, request, client_address) -> None:
        try:
            request.settimeout(self.read_timeout)
            conn = self.context.wrap_socket(request, server_side=True)
        except OSError:
            return
        with conn:
            super().finish_request(conn, client_address)


def https_context(slot: str) -> ssl.SSLContext | None:
    """The server context for `slot`'s pair under HTTPS_DIR, TLS 1.2 or later, or None when the volume holds no pair."""
    folder = os.path.join(HTTPS_DIR, slot)
    if not os.path.exists(os.path.join(folder, "cert.pem")):
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem"))
    return context


def servers(role: str, bind: str, ports: tuple[int, ...], upstream: tuple[tuple[str, int], ...]) -> list[Server]:
    """The listening servers of `role` on `bind` at `ports`, sending on to `upstream`; none is started. The edge's https ones
    follow its others, each on its port of HTTPS_PORTS, or on one the kernel picks when `ports` asks for that."""
    if role == "origin":
        return [Server((bind, ports[0]), serve_origin)]
    if role == "cache":
        fetch = upstream_fetch(upstream[0])
        shared, own = Cache(fetch), Cache(fetch, leaky=True)
        modes = ("first", *(mode for _, mode in APART.values()))
        return [*(Server((bind, port), functools.partial(shared.serve, mode=mode)) for port, mode in zip(ports, modes, strict=False)),
                Server((bind, ports[-1]), own.serve)]
    edge = Edge(upstream)
    pairs = [(port, context) for slot, port in HTTPS_PORTS.items() if (context := https_context(slot)) is not None]
    each = (edge.weak, edge.clean, edge.changing, *(edge.apart(port) for port in APART), edge.leaky)
    return [*(Server((bind, port), one) for port, one in zip(ports, each, strict=True)),
            *(TLSServer((bind, port if ports[0] else 0), edge.weak, context) for port, context in pairs)]


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in ROLES:
        print(f"usage: server.py {'|'.join(ROLES)}", file=sys.stderr)
        return 2
    role = argv[1]
    threads = [threading.Thread(target=one.serve_forever, daemon=True) for one in servers(role, "0.0.0.0", PORTS[role], UPSTREAM[role])]
    for thread in threads:
        thread.start()
    print(f"{role} listening", flush=True)
    for thread in threads:
        thread.join()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
