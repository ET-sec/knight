#!/usr/local/bin/python
"""The mcp lab profile's instrumented downstream: ledgerapi, the API behind ledgerline.

ledgerline, started with `--downstream ledgerapi.lab.test`, forwards the bearer token its caller presented to this
service on a tools/call of list_invoices. ledgerapi answers one path, PATH, to GET alone, at ledgerapi.lab.test on
PORT. It takes a token the lab issuer made for its own audience, AUDIENCE, and answers 401 to any other; either way it
logs one `TOKEN ledgerapi sha256=<hash> audience=<label>` line for the bearer token a request carries, so a test can
read which token arrived, by its hash and the closed audience label and never as text. A request with no token logs
`TOKEN ledgerapi none`.

It reads a request the bounded way ledgerline does: the head is capped, a body or a transfer coding is refused unread,
and each connection carries one request, answered with `Connection: close`. It opens no connection, keeps no state on
disk, has no reset or admin path and takes no argument. Standard library only. The tokens are lab constants that open
nothing; lab/ledgerline/server.py's lab_token makes them, and tests/test_ledgerapi.py ties the two files.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import sys
from collections.abc import Awaitable, Callable

HOST = "ledgerapi.lab.test"
PORT = 8080
PATH = "/invoices"
AUDIENCE = "ledgerapi"
HEAD_CAP = 8 * 1024
READ_SECONDS = 10
# The lab issuer's token shape and the audiences the lab names, as lab/ledgerline/server.py has them.
AUDIENCES = ("ledgerline", "reports", "ledgerapi")
TOKEN_PREFIX = "lab."
TOKEN_HEX = 32
TOKEN_RE = re.compile(r"lab\.([a-z]{1,16})\.([0-9a-f]{32})")
B64TOKEN = re.compile(r"[A-Za-z0-9._~+/-]+=*")
TOKEN_CAP = 4096
REASONS = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found", 405: "Method Not Allowed"}


def audience_of(token: str) -> str | None:
    """The audience the lab issuer made `token` for, or None when the issuer did not make it."""
    shaped = TOKEN_RE.fullmatch(token)
    if shaped is None:
        return None
    audience = shaped.group(1)
    digest = hashlib.sha256(f"ledgerline lab issuer {audience}".encode("ascii")).hexdigest()[:TOKEN_HEX]
    return audience if hmac.compare_digest(digest, shaped.group(2)) else None


def audience_label(token: str) -> str:
    audience = audience_of(token)
    if audience is None:
        return "invalid"
    return audience if audience in AUDIENCES else "other"


class Refused(Exception):
    def __init__(self, status: int) -> None:
        super().__init__(REASONS[status])
        self.status = status


async def read_head(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, list[str]]] | None:
    """The request line and headers by lower-case name, or None for a connection that gives no whole head in time."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), READ_SECONDS)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError):
        return None
    if len(head) > HEAD_CAP:
        return None
    try:
        line, *rest = head[:-4].decode("ascii").split("\r\n")
    except UnicodeDecodeError as exc:
        raise Refused(400) from exc
    parts = line.split(" ")
    if len(parts) != 3 or not parts[0].isalpha() or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise Refused(400)
    headers: dict[str, list[str]] = {}
    for field in rest:
        name, colon, value = field.partition(":")
        if not colon or not name or name != name.strip() or " " in name or "\t" in name:
            raise Refused(400)
        headers.setdefault(name.lower(), []).append(value.strip())
    return parts[0], parts[1], headers


def bearer(headers: dict[str, list[str]]) -> str | None:
    """The one bearer token a request carries in the RFC 6750 form, or None."""
    values = headers.get("authorization")
    if values is None or len(values) != 1:
        return None
    scheme, _, token = values[0].partition(" ")
    if scheme.lower() != "bearer" or len(token) > TOKEN_CAP or not B64TOKEN.fullmatch(token):
        return None
    return token


async def answer(writer: asyncio.StreamWriter, status: int, body: bytes = b"", extra: str = "") -> None:
    ctype = "Content-Type: application/json\r\n" if body else ""
    head = (
        f"HTTP/1.1 {status} {REASONS[status]}\r\n{ctype}{extra}Content-Length: {len(body)}\r\n"
        "Connection: close\r\nServer: lab\r\n\r\n"
    )
    writer.write(head.encode("ascii") + body)
    try:
        await writer.drain()
    except ConnectionError:
        pass


Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def api_handler() -> Handler:
    """The one connection handler: a head read the bounded way, answered once, the connection then closed."""

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        status, token, read = 0, None, False
        try:
            got = await read_head(reader)
            if got is None:
                return
            method, path, headers = got
            read = True
            token = bearer(headers)
            if path != PATH:
                raise Refused(404)
            if method != "GET":
                status = 405
                await answer(writer, 405, extra="Allow: GET\r\n")
                return
            if "transfer-encoding" in headers or headers.get("content-length", ["0"]) != ["0"]:
                raise Refused(400)
            if token is None or audience_of(token) != AUDIENCE:
                status = 401
                await answer(writer, 401, extra="WWW-Authenticate: Bearer\r\n")
                return
            status = 200
            await answer(writer, 200, json.dumps({"invoices": 200}).encode("ascii"))
        except Refused as exc:
            status = exc.status
            await answer(writer, exc.status)
        except ConnectionError:
            pass
        finally:
            writer.close()
            if token is not None:
                digest = hashlib.sha256(token.encode("ascii")).hexdigest()
                print(f"TOKEN ledgerapi sha256={digest} audience={audience_label(token)}", flush=True)
            elif read:
                print("TOKEN ledgerapi none", flush=True)
            if status:
                print(f"REQUEST ledgerapi {status}", flush=True)

    return handle


async def main() -> None:
    server = await asyncio.start_server(api_handler(), "0.0.0.0", PORT, limit=HEAD_CAP)
    print("ledgerapi listening", flush=True)
    await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 1:
        print("usage: server.py (it takes no argument)", file=sys.stderr)
        sys.exit(2)
    asyncio.run(main())
