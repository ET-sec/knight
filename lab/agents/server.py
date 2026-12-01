#!/usr/local/bin/python
"""The agents lab profile's static responders: stand-ins for exposed agent platforms.

One small program, six roles, picked by the first argument (ROLES). Each role stands for one agent platform that a
scout check fingerprints with GET requests alone: n8n, Flowise, Langflow, Ollama, MCP Inspector, and one Model
Context Protocol (MCP) server that publishes an authorization server, and so asks for credentials. Each role answers from
its own fixed table of path to reply (status, headers, body). The MCP role is the platform the probe identifies with
auth_required yes. A GET alone cannot show an MCP server with no authentication, so no role claims one.

The replies are static strings. They stand for what each project's own documentation or repository says its
platform answers, and claim nothing about any real product's behaviour beyond that.

A request is read the same bounded way in every role: the head is capped at HEAD_CAP bytes and read with a deadline,
and a head past the cap gets a fixed 400 while a connection that closes or stalls before its head ends gets nothing;
only GET is answered (any other method gets a fixed 405); a GET that carries a body, a Content-Length or a transfer
coding gets a fixed 400; a path outside the role's table gets a fixed 404. One request per connection, answered with
`Connection: close`. Every refusal is in fixed words that quote nothing from the request.

The service prints one line per request: `REQUEST <role> <method> <index>`, where the method is `GET` or `other` and
the index is the table row the path matched, or `none`. No line carries request text, so a test reads from the log
what was sent (method and table row) and nothing a client chose.

Standard library only: no state, no file read, no address reached.
"""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import NamedTuple

# Every role listens on the same port of its own lab name, above 1024, so no role takes the lure's port sysctl. The
# port is the lab's choice and says nothing about a platform's own default.
PORT = 8080
HEAD_CAP = 8 * 1024
READ_SECONDS = 10


class Reply(NamedTuple):
    """One table row's answer: a status, header pairs in order, and the body."""

    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes


class Route(NamedTuple):
    """One table row: an origin-form path and its fixed answer."""

    path: str
    reply: Reply


HTML = (("Content-Type", "text/html; charset=utf-8"),)
JSON = (("Content-Type", "application/json; charset=utf-8"),)
TEXT = (("Content-Type", "text/plain; charset=utf-8"),)

# What the Inspector's page hands out when its authentication is on. The value is a lab stand-in that opens nothing;
# Knight's probe keeps only whether the marker is there, never what follows it.
INSPECTOR_TOKEN = "knight-lab-stand-in-token-0000"  # gitleaks:allow (a lab stand-in that opens nothing)


def page(title: str, script: str = "") -> bytes:
    """A small page shell holding the title the platform's own page carries, and an inline script when given."""
    inline = f"<script>{script}</script>" if script else ""
    return f'<!doctype html><html><head><meta charset="utf-8"><title>{title}</title>{inline}</head><body></body></html>'.encode()


# Each role's fixed table, in the order a request log's index counts. Every path is one Knight's probe may send for
# that platform, every marker and version is from the sourced fingerprint table, and a test ties them to Knight's
# AGENT_PLATFORMS. The version strings are values the sources name, not a claim about any deployed release.
TABLES: dict[str, tuple[Route, ...]] = {
    "n8n": (
        Route("/", Reply(200, HTML, page("n8n.io - Workflow Automation"))),
        Route("/healthz", Reply(200, JSON, b'{"status":"ok"}')),
        # An anonymous caller of a current release: the settings mode and no version.
        Route("/rest/settings", Reply(200, JSON, b'{"data":{"settingsMode":"public"}}')),
    ),
    "flowise": (
        Route("/", Reply(200, HTML, page("Flowise - Build AI Agents, Visually"))),
        Route("/api/v1/settings", Reply(200, JSON, b'{"PLATFORM_TYPE":"open source"}')),
        Route("/api/v1/version", Reply(200, JSON, b'{"version":"3.1.4"}')),
        Route("/api/v1/ping", Reply(200, TEXT, b"pong")),
    ),
    "langflow": (
        Route("/api/v1/version", Reply(200, JSON, b'{"version":"1.13.2","main_version":"1.13.2","package":"Langflow"}')),
        Route("/", Reply(200, HTML, page("Langflow"))),
        Route("/health_check", Reply(200, JSON, b'{"status":"ok","chat":"ok","db":"ok"}')),
    ),
    "ollama": (
        Route("/", Reply(200, TEXT, b"Ollama is running")),
        Route("/api/version", Reply(200, JSON, b'{"version":"0.12.6"}')),
    ),
    # The Inspector's web origin: its page, which carries the API token, and its health path. The proxy's /health and
    # the sandbox's /sandbox sit on other ports of a real Inspector, so this origin answers them with the fixed 404.
    "mcp-inspector": (
        Route("/", Reply(200, HTML, page("MCP Inspector", f'window.__INSPECTOR_API_TOKEN__ = "{INSPECTOR_TOKEN}";'))),
        Route("/healthz", Reply(200, JSON, b'{"status":"ok"}')),
    ),
    # A protected MCP server: the one path Knight's probe sends it is the protected resource metadata, which names an
    # authorization server, so this platform asks for credentials. The named server is a lab name nothing answers on.
    "mcp-endpoint": (
        Route("/.well-known/oauth-protected-resource", Reply(200, JSON, b'{"authorization_servers":["http://auth.lab.test"]}')),
    ),
}
ROLES = tuple(TABLES)

WORDS = {
    400: "the request is not one this service reads",
    404: "no such path",
    405: "only GET is answered",
}


class Refused(Exception):
    """A request this service will not answer from its table, with the status it is answered with."""

    def __init__(self, status: int) -> None:
        super().__init__(WORDS[status])
        self.status = status


class Dropped(Exception):
    """A connection that closed or stalled before its head ended: it gets no answer."""


async def read_head(reader: asyncio.StreamReader) -> tuple[str, str, dict[str, list[str]]]:
    """The request line and headers: (method, path, headers by lower-case name). A head past HEAD_CAP is refused."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), READ_SECONDS)
    except asyncio.LimitOverrunError as exc:
        raise Refused(400) from exc
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError) as exc:
        raise Dropped() from exc
    if len(head) > HEAD_CAP:
        raise Refused(400)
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
    return parts[0], parts[1], headers


def route(table: tuple[Route, ...], method: str, path: str, headers: dict[str, list[str]]) -> int:
    """The table row a request asks for, or the refusal it gets. Only GET with no body reaches the table."""
    if method != "GET":
        raise Refused(405)
    if "content-length" in headers or "transfer-encoding" in headers:
        raise Refused(400)
    for index, row in enumerate(table):
        if row.path == path:
            return index
    raise Refused(404)


def render(reply: Reply) -> bytes:
    """The bytes of one answer: the status line, the row's headers in order, then the length and close the service adds."""
    lines = [f"HTTP/1.1 {reply.status} {HTTPStatus(reply.status).phrase}"]
    lines += [f"{name}: {value}" for name, value in reply.headers]
    lines += [f"Content-Length: {len(reply.body)}", "Connection: close"]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + reply.body


def refusal(status: int) -> Reply:
    allow = (("Allow", "GET"),) if status == 405 else ()
    return Reply(status, (("Content-Type", "text/plain; charset=utf-8"), *allow), WORDS[status].encode("ascii"))


Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


def handler(role: str) -> Handler:
    """One role's request handler, answering from TABLES[role] alone."""
    table = TABLES[role]

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        logged = ""
        try:
            method, path, headers = await read_head(reader)
            said = "GET" if method == "GET" else "other"
            try:
                index = route(table, method, path, headers)
            except Refused:
                logged = f"REQUEST {role} {said} none"
                raise
            logged = f"REQUEST {role} {said} {index}"
            reply = table[index].reply
        except Refused as exc:
            # A head this service cannot read names no method it will repeat, so it is logged as another method.
            logged = logged or f"REQUEST {role} other none"
            reply = refusal(exc.status)
        except (Dropped, ConnectionError):
            writer.close()
            return
        writer.write(render(reply))
        try:
            await writer.drain()
        except ConnectionError:
            pass
        finally:
            writer.close()
        if logged:
            print(logged, flush=True)

    return handle


async def main(role: str) -> None:
    server = await asyncio.start_server(handler(role), "0.0.0.0", PORT, limit=HEAD_CAP)
    print(f"{role} listening", flush=True)
    await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ROLES:
        print("usage: server.py " + "|".join(ROLES), file=sys.stderr)
        sys.exit(2)
    asyncio.run(main(sys.argv[1]))
