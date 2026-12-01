"""The agents lab profile's static responders (lab/agents/server.py), driven in process.

Six roles stand for exposed agent platforms; each answers only GET, and only the paths
of its own fixed table, with a fixed refusal for everything else, and logs the method and the table row it matched,
never request text. Every test here failed before the change, since lab/agents/server.py did not exist.

The handler tests swap in a stand-in table whose paths and bodies are made up for the test and name no platform, so
they hold whatever the sourced rows say. The server is the lab image's program, not part of Knight, so it is loaded
from its file. Nothing here reaches a network, and no test bounds the wall clock.
"""

from __future__ import annotations

import ast
import asyncio
import importlib.util
import runpy
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "lab" / "agents" / "server.py"
ROLE_NAMES = ("n8n", "flowise", "langflow", "ollama", "mcp-inspector", "mcp-endpoint")


def _server() -> ModuleType:
    spec = importlib.util.spec_from_file_location("knight_lab_agents", SERVER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Writer:
    """The parts of asyncio.StreamWriter the handler uses, keeping what it writes."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.data += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


def _drive(handler, raw: bytes, limit: int) -> Writer:
    writer = Writer()

    async def go() -> None:
        reader = asyncio.StreamReader(limit=limit)
        reader.feed_data(raw)
        reader.feed_eof()
        await handler(reader, writer)

    asyncio.run(go())
    assert writer.closed
    return writer


def _stand_in(server: ModuleType):
    """A made-up two row table: one plain answer and one credential challenge. It names no platform."""
    return (
        server.Route("/stand-in/zero", server.Reply(200, (("Content-Type", "application/json"),), b'{"row": 0}')),
        server.Route("/stand-in/one", server.Reply(401, (("WWW-Authenticate", "Basic"),), b"")),
    )


def _get(path: str, extra: str = "", method: str = "GET") -> bytes:
    return f"{method} {path} HTTP/1.1\r\nHost: n8n.lab.test:8080\r\n{extra}Connection: close\r\n\r\n".encode("ascii")


def test_each_role_answers_only_its_table_and_only_to_a_get(monkeypatch, capsys):
    server = _server()
    table = _stand_in(server)
    monkeypatch.setitem(server.TABLES, "n8n", table)
    handle = server.handler("n8n")

    # A GET for a row's path gets that row's answer, byte for byte, with the length and close the service adds.
    for row in table:
        sent = _drive(handle, _get(row.path), server.HEAD_CAP)
        assert bytes(sent.data) == server.render(row.reply)
    assert bytes(_drive(handle, _get("/stand-in/zero"), server.HEAD_CAP).data).startswith(b"HTTP/1.1 200 OK\r\n")
    assert b"\r\nConnection: close\r\n" in server.render(table[0].reply)

    def status(raw: bytes) -> int:
        return int(bytes(_drive(handle, raw, server.HEAD_CAP).data).split(b" ", 2)[1])

    # Every method but GET is refused, on a table path too, with Allow naming GET alone.
    for method in ("POST", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH", "CONNECT"):
        sent = bytes(_drive(handle, _get("/stand-in/zero", method=method), server.HEAD_CAP).data)
        assert sent.startswith(b"HTTP/1.1 405 ") and b"\r\nAllow: GET\r\n" in sent and b'"row"' not in sent
    # A path outside the table, a query on a table path, and a near miss each get the fixed 404.
    for path in ("/", "/stand-in", "/stand-in/zero?x=1", "/stand-in/zero/", "/STAND-IN/ZERO", "//stand-in/zero"):
        assert status(_get(path)) == 404
    # A GET that carries a body, a length or a transfer coding is not one the table answers.
    assert status(_get("/stand-in/zero", "Content-Length: 0\r\n")) == 400
    assert status(_get("/stand-in/zero", "Transfer-Encoding: chunked\r\n")) == 400
    # A head that is not one plain request line and headers is refused, and so is one not in ASCII.
    assert status(b"GET /stand-in/zero\r\n\r\n") == 400
    assert status(b"GET stand-in/zero HTTP/1.1\r\n\r\n") == 400
    assert status(b"GET /stand-in/zero HTTP/1.1\r\n folded: x\r\n\r\n") == 400
    assert status("GET /stand-in/zéro HTTP/1.1\r\n\r\n".encode("utf-8")) == 400
    # A head past the cap is refused in fixed words, as a request this service does not read; a connection that
    # closes before its head ends gets no answer at all.
    assert status(_get("/stand-in/zero", "X-Pad: " + "a" * server.HEAD_CAP + "\r\n")) == 400
    assert status(b"GET /stand-in/zero HTTP/1.1\r\nX-Pad: " + b"a" * (2 * server.HEAD_CAP)) == 400
    assert bytes(_drive(handle, b"GET /stand-in/zero HTTP/1.1\r\n", server.HEAD_CAP).data) == b""
    # A refusal's body is fixed words and quotes nothing from the request.
    sent = bytes(_drive(handle, _get("/quoted-back-or-not"), server.HEAD_CAP).data)
    assert b"quoted-back-or-not" not in sent and sent.endswith(server.WORDS[404].encode("ascii"))
    capsys.readouterr()


def test_the_request_log_holds_a_method_and_an_index_and_no_request_text(monkeypatch, capsys):
    server = _server()
    monkeypatch.setitem(server.TABLES, "flowise", _stand_in(server))
    handle = server.handler("flowise")
    tell = "tell-tale-7f3a"
    _drive(handle, _get("/stand-in/one", f"User-Agent: {tell}\r\n"), server.HEAD_CAP)
    _drive(handle, _get("/stand-in/zero"), server.HEAD_CAP)
    _drive(handle, _get(f"/{tell}"), server.HEAD_CAP)
    _drive(handle, _get("/stand-in/zero", method=tell.replace("-", "").upper()[:4] + "X"), server.HEAD_CAP)
    _drive(handle, _get("/stand-in/zero", method="POST"), server.HEAD_CAP)
    _drive(handle, f"GET /{tell}\r\n\r\n".encode("ascii"), server.HEAD_CAP)
    # A head past the cap is a request too, refused and logged as another method.
    _drive(handle, _get(f"/{tell}", "X-Pad: " + "a" * server.HEAD_CAP + "\r\n"), server.HEAD_CAP)
    # A connection that sends no whole head is not a request and is not logged.
    _drive(handle, b"GET /stand-in/zero", server.HEAD_CAP)
    out = capsys.readouterr().out
    assert out.splitlines() == [
        "REQUEST flowise GET 1",
        "REQUEST flowise GET 0",
        "REQUEST flowise GET none",
        "REQUEST flowise other none",
        "REQUEST flowise other none",
        "REQUEST flowise other none",
        "REQUEST flowise other none",
    ]
    assert tell not in out and "TELLX" not in out and "POST" not in out


def test_the_server_imports_only_the_standard_library_and_runs_every_role_from_one_file():
    tree = ast.parse(SERVER.read_text())
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported and imported <= set(sys.stdlib_module_names) | {"__future__"}
    # It reads no file, no environment value and opens no connection of its own: it only listens.
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} | {
        node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not names & {"open", "environ", "getenv", "open_connection", "create_connection", "urlopen", "Path"}
    server = _server()
    assert server.ROLES == ROLE_NAMES
    dockerfile = (SERVER.parent / "Dockerfile").read_text()
    assert "\nUSER 65534:65534\n" in dockerfile
    assert 'ENTRYPOINT ["/opt/lab/server.py"]' in dockerfile
    assert "pip install" not in dockerfile and "apt-get" not in dockerfile and "apk" not in dockerfile


@pytest.mark.parametrize("role", ["", "lure", "n8n extra", "assistant"])
def test_the_server_refuses_a_role_it_does_not_have(role, monkeypatch, capsys):
    # Run as the image runs it, in this process: a role it does not have stops it before anything listens.
    monkeypatch.setattr(sys, "argv", [str(SERVER), *role.split()])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(str(SERVER), run_name="__main__")
    assert stopped.value.code == 2
    assert "usage: server.py " + "|".join(ROLE_NAMES) in capsys.readouterr().err


# Paths no table may hold, as no profile may send them: the Inspector proxy's paths that start a process or open a
# connection and its token-guarded API, the listings of what a server holds, and the paths the sources left unsettled.
NEVER = ("/stdio", "/sse", "/mcp", "/api/tags", "/api/ps", "/v1/models", "/metrics", "/api/v1/config", "/health")


def test_every_role_answers_a_table_and_only_the_mcp_role_asks_for_credentials():
    # The tables hold the sourced rows: every role answers at least one origin-form path with a 2xx, its rows carry no
    # header the service adds itself and no path from NEVER, and only the MCP role publishes an authorization server,
    # so the lab holds one platform the probe identifies with auth_required yes.
    server = _server()
    publishes = set()
    for role, table in server.TABLES.items():
        assert table, f"role {role} has no rows"
        paths = [row.path for row in table]
        assert len(set(paths)) == len(paths)
        assert any(200 <= row.reply.status < 300 for row in table)
        for row in table:
            assert row.path.startswith("/") and not row.path.startswith("//") and " " not in row.path and "?" not in row.path
            assert row.path not in NEVER
            # The Inspector's whole /api/ tree is behind its token; using a token a page handed out is not scout work.
            assert not (role == "mcp-inspector" and row.path.startswith("/api/"))
            names = {name.lower() for name, _ in row.reply.headers}
            assert not names & {"content-length", "connection", "transfer-encoding"}
            server.render(row.reply)
            if b'"authorization_servers"' in row.reply.body:
                publishes.add(role)
    assert publishes == {"mcp-endpoint"}
    (well_known,) = server.TABLES["mcp-endpoint"]
    assert (well_known.path, well_known.reply.status) == ("/.well-known/oauth-protected-resource", 200)


def test_the_inspector_page_carries_a_token_after_its_marker():
    # The token must be there for the probe's test that it never prints a body to mean anything.
    server = _server()
    (page, *_) = server.TABLES["mcp-inspector"]
    assert page.path == "/"
    assert f'window.__INSPECTOR_API_TOKEN__ = "{server.INSPECTOR_TOKEN}"'.encode() in page.reply.body
