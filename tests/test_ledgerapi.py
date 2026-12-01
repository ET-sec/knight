"""Tests for the mcp lab profile's instrumented downstream, lab/ledgerapi/server.py.

ledgerapi is the API ledgerline forwards a caller's bearer token to when it is started with `--downstream`. It logs
the SHA-256 of each bearer token it is sent and the audience the lab issuer made the token for, never the token, so a
test can read which token arrived. Like ledgerline it is a lab program, not part of Knight, loaded from its file and
driven in process; nothing here reaches a network. Each test failed before 5.8: the file did not exist.
"""

import ast
import asyncio
import hashlib
import importlib.util
import socket
import sys
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "lab" / "ledgerapi" / "server.py"
LEDGERLINE = ROOT / "lab" / "ledgerline" / "server.py"


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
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

    async def wait_closed(self) -> None:
        return None


def _get(api: ModuleType, path: str = "/invoices", extra: str = "", method: str = "GET") -> int:
    raw = f"{method} {path} HTTP/1.1\r\nHost: ledgerapi.lab.test:8080\r\n{extra}Connection: close\r\n\r\n".encode()
    writer = Writer()

    async def go() -> None:
        reader = asyncio.StreamReader(limit=api.HEAD_CAP)
        reader.feed_data(raw)
        reader.feed_eof()
        await api.api_handler()(reader, writer)

    asyncio.run(go())
    assert writer.closed
    return int(bytes(writer.data).split(b" ", 2)[1])


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def test_the_downstream_logs_a_hash_and_an_audience_label_of_each_bearer_token_and_never_the_token(capsys):
    api = _load("knight_lab_ledgerapi", SERVER)
    ledgerline = _load("knight_lab_ledgerline_for_api", LEDGERLINE)
    assert (api.HOST, api.PORT, api.AUDIENCE) == ("ledgerapi.lab.test", 8080, "ledgerapi")
    # The two files read the lab issuer's tokens the same way.
    assert api.AUDIENCES == ledgerline.AUDIENCES and api.TOKEN_PREFIX == ledgerline.TOKEN_PREFIX
    sent = {audience: ledgerline.lab_token(audience) for audience in (*ledgerline.AUDIENCES, "billing")}
    for audience, token in sent.items():
        assert api.audience_of(token) == audience
    garbage = "garbage-" + "7" * 24
    statuses = {audience: _get(api, extra=f"Authorization: Bearer {token}\r\n") for audience, token in sent.items()}
    # Only its own audience is answered; every token is logged by its hash and its audience label.
    assert statuses == {"ledgerline": 401, "reports": 401, "ledgerapi": 200, "billing": 401}
    assert _get(api, extra=f"Authorization: Bearer {garbage}\r\n") == 401
    assert _get(api) == 401
    out = capsys.readouterr()
    lines = out.out.splitlines()
    for audience, token in sent.items():
        label = audience if audience in api.AUDIENCES else "other"
        assert lines.count(f"TOKEN ledgerapi sha256={_sha256(token)} audience={label}") == 1, audience
    assert f"TOKEN ledgerapi sha256={_sha256(garbage)} audience=invalid" in lines
    assert "TOKEN ledgerapi none" in lines
    for token in (*sent.values(), garbage):
        assert token not in out.out + out.err
    assert lines.count("REQUEST ledgerapi 200") == 1 and lines.count("REQUEST ledgerapi 401") == 5


def test_it_opens_no_outgoing_connection_and_has_no_reset_path(monkeypatch):
    tree = ast.parse(SERVER.read_text())
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported and imported <= set(sys.stdlib_module_names) | {"__future__"}
    api = _load("knight_lab_ledgerapi_quiet", SERVER)
    tried: list[str] = []

    def refuse(name):
        def fail(*args, **kwargs):
            tried.append(name)
            raise AssertionError(f"the downstream called {name}")

        return fail

    for name in ("connect", "connect_ex"):
        monkeypatch.setattr(socket.socket, name, refuse(name))
    for name in ("create_connection", "getaddrinfo", "gethostbyname", "gethostbyname_ex"):
        monkeypatch.setattr(socket, name, refuse(name))
    monkeypatch.setattr(asyncio, "open_connection", refuse("open_connection"))
    token = f"Authorization: Bearer {_load('knight_lab_ledgerline_quiet', LEDGERLINE).lab_token('ledgerapi')}\r\n"
    # One path, GET alone, and a request with a body is refused unread.
    for path in ("/", "/reset", "/admin", "/invoices/", "/invoices?x=1", "/.well-known/oauth-protected-resource"):
        assert _get(api, path, token) == 404, path
    for method in ("POST", "DELETE", "PUT"):
        assert _get(api, method=method, extra=token) == 405, method
    assert _get(api, extra=token + "Content-Length: 5\r\n") == 400
    assert _get(api, extra=token + "Transfer-Encoding: chunked\r\n") == 400
    assert _get(api, extra=token) == 200
    assert tried == []
