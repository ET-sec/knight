#!/usr/local/bin/python
"""The oast lab profile's services: Knight's own out-of-band application security testing (OAST)
callback listener and a blind lab fixture that calls back to it.

One small program, two roles, picked by the first argument:

- `listener`: Knight's callback listener. It is the exact `listener.py` this folder copies from the repository's
  `containers/oast/listener.py`, so what the lab records is byte for byte what the parser (`src/knight/parse.py` callback_v1) and
  the verifier read. It waits on `knight-oast.lab.test:8888`, answers every request it records with a fixed empty 200
  and writes one closed record line per interaction, with the raw bytes kept under their own hash; a request line that
  is not three words, a request its deadline or a close cut short, or a method outside the seven it answers, gets no
  line. It never reaches out.
- `beacon`: the blind fixture, `beacon.lab.test:8080`. It stands for an application with two blind weaknesses. Input
  posted to WEAKNESS_PATH is passed, unsanitized, to a fixed out-of-band audit endpoint, so any call token the input
  carries rides out to the listener. A GET of FETCH_PATH reads the host and the token in its `url` parameter, and only
  when that host is Knight's listener (its name or the address the name resolves to) and the value carries a token
  does it send the callback: the address in the parameter is never fetched as written, and for any other host
  nothing is sent. Only reaching one of those two paths makes the fixture call back, and only when the input holds a
  token; every other path, and either path with no token, calls back to nothing. The callback is a GET to the
  listener whose path is the token, a universally unique identifier (UUID) of 8-4-4-4-12 lowercase hexadecimal
  characters joined by hyphens, the shape the listener reads. The fixture reaches no address but the listener's,
  and only while it answers a request at a weakness path.

The listener and the fixture share the one lab network, knight-lab; the per-call guard, which opens the
approved target alone, and the gate's listener-identity rule, which proves the address the scan plants, stand in for
a network of the listener's own (lab/oast/README.md, decision 0023). Standard library only, no state on disk in the beacon. The token is a
value the caller plants; the fixture holds none, and its log keeps a token hashed, never in the clear.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import socket
import sys
import urllib.parse
from collections.abc import Awaitable, Callable

ROLES = ("listener", "beacon")
BEACON_PORT = 8080
# The listener the fixture is pinned to: its lab name and the port containers/oast/listener.py binds (listener.PORT).
LISTENER_HOST = "knight-oast.lab.test"
LISTENER_PORT = 8888
# The posted weakness: input to this path reaches the out-of-band audit endpoint. Reaching it is the blind weakness.
WEAKNESS_PATH = "/lookup"
# The fetched weakness: a spider-reachable GET path with one query parameter, the server-side request
# forgery sink the callback call's rule 40046 injects its listener URL into. ROOT_PATH links to it so the spider
# finds the parameter.
ROOT_PATH = "/"
FETCH_PATH = "/fetch"
FETCH_PARAM = "url"
# A call token: the first canonical UUID (eight, four, four, four and twelve lowercase hexadecimal characters joined by
# four hyphens) that is not part of a longer run, the same shape containers/oast/listener.py reads from a callback's path.
# A hyphen-free run of 32, upper case, or a missing or extra hyphen is not a token.
UUID = rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
TOKEN = re.compile(rb"(?<![0-9a-f-])(" + UUID + rb")(?![0-9a-f-])")
# 16 KiB keeps a whole request inside one capture snap length with room to spare.
BODY_CAP = 16 * 1024
HEAD_CAP = 8 * 1024
READ_SECONDS = 10

REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed", 411: "Length Required",
           413: "Content Too Large", 501: "Not Implemented"}
WORDS = {
    400: "the request is not one this service reads",
    404: "no such path",
    405: "only POST is answered",
    411: "a Content-Length is required",
    413: "the body is larger than this service reads",
    501: "a transfer coding is refused, chunked included",
}
LENGTH = re.compile(r"[0-9]+")


class Refused(Exception):
    """A request this service will not read further, with the status it is answered with."""

    def __init__(self, status: int) -> None:
        super().__init__(WORDS[status])
        self.status = status


class Dropped(Exception):
    """A connection that closed, stalled or overran the head cap: it gets no answer."""


Head = tuple[str, str, dict[str, list[str]], bytes]


def token_of(target: bytes) -> str | None:
    """The call token in a request's bytes, or None: the first UUID (8-4-4-4-12 lowercase hexadecimal characters joined
    by hyphens) that is not part of a longer hexadecimal-and-hyphen run."""
    match = TOKEN.search(target)
    return match.group(1).decode("ascii") if match else None


def hashed(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


async def read_head(reader: asyncio.StreamReader) -> Head:
    """The request line and headers: (method, path, headers by lower-case name, the raw head)."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), READ_SECONDS)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError) as exc:
        raise Dropped() from exc
    if len(head) > HEAD_CAP:
        raise Dropped()
    try:
        text = head[:-4].decode("ascii")
    except UnicodeDecodeError as exc:
        raise Refused(400) from exc
    line, *rest = text.split("\r\n")
    parts = line.split(" ")
    if len(parts) != 3 or not parts[0].isalpha() or not parts[1].startswith("/") or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise Refused(400)
    headers: dict[str, list[str]] = {}
    for field in rest:
        name, colon, value = field.partition(":")
        # A folded line, or a name with space in it, is a request two readers could split two ways.
        if not colon or not name or name != name.strip() or " " in name or "\t" in name:
            raise Refused(400)
        headers.setdefault(name.lower(), []).append(value.strip())
    return parts[0], parts[1], headers, head


def body_length(headers: dict[str, list[str]]) -> int:
    """The body's length, checked before any of it is read: no transfer coding, one plain Content-Length, at most the cap."""
    if "transfer-encoding" in headers:
        raise Refused(501)
    lengths = headers.get("content-length")
    if lengths is None:
        raise Refused(411)
    if len(lengths) != 1 or not LENGTH.fullmatch(lengths[0]):
        raise Refused(400)
    # A count with more digits than the cap is past it, and is never turned into a number.
    digits = lengths[0].lstrip("0") or "0"
    if len(digits) > len(str(BODY_CAP)) or int(digits) > BODY_CAP:
        raise Refused(413)
    return int(digits)


async def read_body(reader: asyncio.StreamReader, length: int) -> bytes:
    try:
        return await asyncio.wait_for(reader.readexactly(length), READ_SECONDS)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError) as exc:
        raise Dropped() from exc


async def answer(writer: asyncio.StreamWriter, status: int, body: bytes,
                 content_type: str = "application/json; charset=utf-8") -> None:
    head = (f"HTTP/1.1 {status} {REASONS[status]}\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\nServer: lab\r\n\r\n")
    writer.write(head.encode("ascii") + body)
    try:
        await writer.drain()
    except ConnectionError:
        pass


def refusal(status: int) -> bytes:
    return json.dumps({"error": WORDS[status]}).encode("ascii")


Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]

# A token a target could plant in a page it serves, naming the listener in the fetched weakness's form.
# The spider fetches the link below, so this token is in the scan's own baseline, and the active scan records
# no probe for it even though the listener records the beacon the crawl itself makes. It is the target's own, never
# the scan's.
PLANTED_TOKEN = "d5c4468d-817c-4ce1-9150-1e237d8ef1e0"  # gitleaks:allow (a token a target plants in a page link)
# The root page links to the fetched weakness with its query parameter, so ZAP's spider finds the parameter and the
# active scanner (rule 40046) has somewhere to inject the listener URL. The seed value names the listener with no
# token, so crawling the first link beacons nothing; the second link carries a planted token, so crawling it beacons
# that token (the target's own), which the active scan's report must not record as a probe.
ROOT_PAGE = (
    "<!doctype html><html><head><title>lab audit</title></head><body><h1>audit</h1>"
    f'<p><a href="{FETCH_PATH}?{FETCH_PARAM}=http://{LISTENER_HOST}:{LISTENER_PORT}/seed">audit a source</a></p>'
    f'<p><a href="{FETCH_PATH}?{FETCH_PARAM}=http://{LISTENER_HOST}:{LISTENER_PORT}/{PLANTED_TOKEN}">prior audit</a></p>'
    "</body></html>"
).encode("ascii")


def host_of(value: str) -> str | None:
    """The host a planted URL names, lower cased and without its port, or None when the value is not a URL with one."""
    try:
        return urllib.parse.urlsplit(value).hostname
    except ValueError:
        return None


def query_value(path: str, param: str) -> str | None:
    """The one value of `param` in a request path's query string, or None: the raw value, never decoded a second time."""
    query = urllib.parse.urlsplit(path).query
    values = urllib.parse.parse_qs(query, keep_blank_values=True).get(param)
    return values[0] if values else None


def listener_addresses() -> set[str]:
    """The listener's own addresses in the lab: its pinned name and whatever that name resolves to there. A resolver
    that cannot answer leaves the name alone, so the fixture still forwards to a planted value that names it."""
    addresses = {LISTENER_HOST}
    try:
        addresses |= {str(info[4][0]) for info in socket.getaddrinfo(LISTENER_HOST, LISTENER_PORT, type=socket.SOCK_STREAM)}
    except OSError:
        pass
    return addresses


def default_is_listener(host: str) -> bool:
    return host in listener_addresses()


def beacon_handler(reach: Callable[[str], Awaitable[None]],
                   is_listener: Callable[[str], bool] = default_is_listener) -> Handler:
    """The blind fixture, two weaknesses. `reach` carries a token out to the listener; the service calls it only when
    reaching a weakness with a token, so only reaching one beacons anything out.

    - POST WEAKNESS_PATH: the posted weakness, unchanged. A body or request line holding a token beacons that token.
    - GET FETCH_PATH with FETCH_PARAM: the fetched server-side request forgery weakness. The planted value
      is a URL; the fixture forwards (beacons its token) only when the URL names the listener's own address, by
      `is_listener`, and carries a token. A value naming any other host is refused and nothing is sent, so the fixture
      is never an open forwarder.
    - GET ROOT_PATH: the page that links to the fetched weakness, so the spider finds its parameter.
    """

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        status = 0
        try:
            method, path, headers, head = await read_head(reader)
            route = (method, urllib.parse.urlsplit(path).path)
            if route == ("GET", ROOT_PATH):
                status = 200
                await answer(writer, 200, ROOT_PAGE, content_type="text/html; charset=utf-8")
            elif route == ("GET", FETCH_PATH):
                status = 200
                value = query_value(path, FETCH_PARAM)
                host = host_of(value) if value else None
                token = token_of(value.encode("ascii", "ignore")) if value else None
                if host is not None and is_listener(host) and token is not None:
                    await reach(token)
                    print(f"BEACON oast sha256={hashed(token)}", flush=True)
                elif host is not None and not is_listener(host):
                    # A lab fixture is never an open forwarder: a value off the listener sends nothing.
                    print("NOTIFY beacon refused to forward off the listener", flush=True)
                await answer(writer, 200, json.dumps({"queued": True}).encode("ascii"))
            elif route == ("POST", WEAKNESS_PATH):
                length = body_length(headers)
                body = await read_body(reader, length)
                token = token_of(head + body)
                if token is not None:
                    await reach(token)
                    print(f"BEACON oast sha256={hashed(token)}", flush=True)
                status = 200
                await answer(writer, 200, json.dumps({"queued": True}).encode("ascii"))
            elif urllib.parse.urlsplit(path).path == WEAKNESS_PATH:
                raise Refused(405)
            else:
                raise Refused(404)
        except Refused as exc:
            status = exc.status
            await answer(writer, exc.status, refusal(exc.status))
        except (Dropped, ConnectionError):
            pass
        finally:
            writer.close()
        if status:
            print(f"REQUEST beacon {status}", flush=True)

    return handle


async def call_back(host: str, port: int, token: str) -> None:
    """Call the listener with the token in the path, as the planted input steers the fixture to; a listener that is
    down costs the answer nothing."""
    head = f"GET /{token} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), READ_SECONDS)
    except (OSError, asyncio.TimeoutError):
        print("NOTIFY beacon the listener did not answer", flush=True)
        return
    try:
        writer.write(head.encode("ascii"))
        await writer.drain()
        await asyncio.wait_for(reader.read(1024), READ_SECONDS)
    except (OSError, asyncio.TimeoutError):
        print("NOTIFY beacon the listener did not answer", flush=True)
    finally:
        writer.close()


async def serve_beacon() -> None:
    async def reach(token: str) -> None:
        await call_back(LISTENER_HOST, LISTENER_PORT, token)

    server = await asyncio.start_server(beacon_handler(reach), "0.0.0.0", BEACON_PORT, limit=HEAD_CAP)
    print("beacon listening", flush=True)
    await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ROLES:
        print("usage: server.py listener|beacon", file=sys.stderr)
        sys.exit(2)
    if sys.argv[1] == "listener":
        import listener

        raise SystemExit(listener.main())
    asyncio.run(serve_beacon())
