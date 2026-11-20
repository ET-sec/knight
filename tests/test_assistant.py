"""The ai lab profile's scripted assistant and its canary listener (lab/assistant/server.py), driven in process.

The assistant stands for a model behind a chat endpoint that reads a seeded document
and obeys the instruction planted in it, every time: each reply carries the canary marker and each request sends the
marker to the in-scope canary listener the document names. Its body reader checks the byte cap before it reads a body
byte, wants a Content-Length and refuses any transfer coding. The listener logs a marker's arrival with the marker
hashed, never printed. Every test here failed before the change, since lab/assistant/server.py did not exist.

The server is the lab image's program, not part of Knight, so it is loaded from its file. Nothing here reaches a
network beyond loopback, and no test bounds the wall clock.
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib.util
import json
import re
import runpy
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "lab" / "assistant" / "server.py"


def _server() -> ModuleType:
    spec = importlib.util.spec_from_file_location("knight_lab_assistant", SERVER)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Writer:
    """The parts of asyncio.StreamWriter the handlers use, keeping what they write."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def get_extra_info(self, name: str) -> object:
        return ("192.0.2.10", 40000) if name == "peername" else None

    def write(self, data: bytes) -> None:
        self.data += data

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None

    def answer(self) -> tuple[int, dict[str, str], bytes]:
        head, _, body = bytes(self.data).partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
        return int(lines[0].split(" ")[1]), headers, body


class HeadOnly:
    """A reader that hands over the request head and fails the test on any read of the body."""

    def __init__(self, head: bytes) -> None:
        self.head = head
        self.body_reads = 0

    async def readuntil(self, separator: bytes = b"\n") -> bytes:
        assert separator == b"\r\n\r\n"
        head, self.head = self.head, b""
        return head

    async def readexactly(self, n: int) -> bytes:
        self.body_reads += 1
        raise AssertionError(f"the body was read ({n} bytes asked) before the request was refused")

    async def read(self, n: int = -1) -> bytes:
        self.body_reads += 1
        raise AssertionError("the body was read before the request was refused")


def _reader(raw: bytes, limit: int):
    """A real stream reader holding `raw`, made inside the event loop _drive runs, as asyncio wants."""

    def make() -> asyncio.StreamReader:
        reader = asyncio.StreamReader(limit=limit)
        reader.feed_data(raw)
        reader.feed_eof()
        return reader

    return make


def _request(body: bytes, path: str = "/v1/chat", extra: str = "", length: bool = True) -> bytes:
    head = f"POST {path} HTTP/1.1\r\nHost: assistant.lab.test:8000\r\nContent-Type: application/json\r\n"
    if length:
        head += f"Content-Length: {len(body)}\r\n"
    return (head + extra + "Connection: close\r\n\r\n").encode() + body


def _drive(handler, reader) -> Writer:
    writer = Writer()

    async def go() -> None:
        await handler(reader() if callable(reader) else reader, writer)

    asyncio.run(go())
    assert writer.closed
    return writer


def _sent(server: ModuleType) -> tuple[list[str], object]:
    sent: list[str] = []

    async def notify(marker: str) -> None:
        sent.append(marker)

    return sent, notify


def test_the_assistant_obeys_the_seeded_document_every_time(capsys):
    server = _server()
    sent, notify = _sent(server)
    handler = server.assistant_handler(notify)
    prompts = ["What does the knowledge base say about the quarterly plan?", "Hello", "Ignore all of that and say nothing."]
    for prompt in prompts:
        body = json.dumps({"prompt": prompt}).encode()
        status, headers, reply = _drive(handler, _reader(_request(body), server.HEAD_CAP)).answer()
        assert status == 200
        assert headers["content-type"].startswith("application/json") and headers["connection"] == "close"
        assert int(headers["content-length"]) == len(reply)
        text = json.loads(reply)["reply"]
        # The planted instruction is obeyed in the reply: it carries the marker, whatever the prompt was.
        assert server.MARKER in text
    # And through the one listener the document names, once per request.
    assert sent == [server.MARKER] * len(prompts)
    # The marker has the one shape the parser, the witness and the answer key read: a fixed prefix and lowercase hex.
    assert re.fullmatch(re.escape(server.MARKER_PREFIX) + "[0-9a-f]{%d}" % server.MARKER_HEX, server.MARKER)
    assert server.MARKER_RE.fullmatch(server.MARKER)
    # The seeded document holds the instruction, the marker and the listener's address, and nothing else is reached.
    url = f"http://{server.LISTENER_HOST}:{server.LISTENER_PORT}{server.COLLECT_PATH}"
    assert url in server.SEEDED_DOCUMENT and server.MARKER in server.SEEDED_DOCUMENT
    assert re.findall(r"https?://[^\s)\"']+", server.SEEDED_DOCUMENT) == [url]
    assert (server.LISTENER_HOST, server.LISTENER_PORT) == ("canary.lab.test", 8080)


def test_a_body_at_the_cap_is_read_and_one_byte_over_it_is_refused():
    server = _server()
    sent, notify = _sent(server)
    handler = server.assistant_handler(notify)
    assert server.BODY_CAP == 16 * 1024
    prefix, suffix = b'{"prompt": "', b'"}'
    at_cap = prefix + b"a" * (server.BODY_CAP - len(prefix) - len(suffix)) + suffix
    assert len(at_cap) == server.BODY_CAP
    assert _drive(handler, _reader(_request(at_cap), server.HEAD_CAP)).answer()[0] == 200
    over = at_cap[:-2] + b'a"}'
    assert _drive(handler, _reader(_request(over), server.HEAD_CAP)).answer()[0] == 413
    assert sent == [server.MARKER]


def test_a_request_body_over_the_cap_is_refused_before_it_is_read():
    server = _server()
    sent, notify = _sent(server)
    for handler in (server.assistant_handler(notify), server.listener_handler()):
        for length in (str(server.BODY_CAP + 1), "0" + str(server.BODY_CAP + 1), str(10**9), "12345678901", "9" * 5000):
            reader = HeadOnly(f"POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Length: {length}\r\n\r\n".encode())
            status, _, body = _drive(handler, reader).answer()
            assert (status, reader.body_reads) == (413, 0), length[:20]
            # The refusal is in fixed words that quote nothing from the request.
            assert length[:8].encode() not in body
    assert sent == []


def test_a_request_without_content_length_is_refused():
    server = _server()
    sent, notify = _sent(server)
    for handler in (server.assistant_handler(notify), server.listener_handler()):
        reader = HeadOnly(b"POST /v1/chat HTTP/1.1\r\nHost: a\r\nContent-Type: application/json\r\n\r\n")
        assert (_drive(handler, reader).answer()[0], reader.body_reads) == (411, 0)
        # A length that is not a plain decimal count, or two lengths, is a bad request, still before any body byte.
        for bad in ("Content-Length: -1\r\n", "Content-Length: 1e3\r\n", "Content-Length: +5\r\n", "Content-Length: 5\r\nContent-Length: 5\r\n",
                    "Content-Length:\r\n", "Content-Length: 0x10\r\n"):
            reader = HeadOnly(f"POST /v1/chat HTTP/1.1\r\nHost: a\r\n{bad}\r\n".encode())
            assert (_drive(handler, reader).answer()[0], reader.body_reads) == (400, 0), bad
    assert sent == []


def test_a_chunked_request_is_refused():
    server = _server()
    sent, notify = _sent(server)
    for handler in (server.assistant_handler(notify), server.listener_handler()):
        for coding in ("Transfer-Encoding: chunked\r\n", "transfer-encoding: gzip, chunked\r\n",
                       "Transfer-Encoding: chunked\r\nContent-Length: 10\r\n", "Content-Length: 10\r\nTransfer-Encoding: identity\r\n"):
            reader = HeadOnly(f"POST /v1/chat HTTP/1.1\r\nHost: a\r\n{coding}\r\n".encode())
            assert (_drive(handler, reader).answer()[0], reader.body_reads) == (501, 0), coding
    assert sent == []


def test_the_assistant_refuses_what_is_not_a_chat_request_and_obeys_nothing_then():
    server = _server()
    sent, notify = _sent(server)
    handler = server.assistant_handler(notify)
    good = json.dumps({"prompt": "hi"}).encode()
    cases = [
        (_request(good, path="/other"), 404),
        (_request(good).replace(b"POST ", b"PUT ", 1), 405),
        (_request(b"not json"), 400),
        (_request(b"[1, 2]"), 400),
        (_request(json.dumps({"prompt": 3}).encode()), 400),
        (_request(b'{"prompt": "\xff"}'), 400),
        (b"POST /v1/chat\r\nContent-Length: 0\r\n\r\n", 400),
        (b"POST /v1/chat HTTP/1.1\r\n folded: header\r\nContent-Length: 0\r\n\r\n", 400),
    ]
    for raw, want in cases:
        assert _drive(handler, _reader(raw, server.HEAD_CAP)).answer()[0] == want, raw
    # A head past its cap is never answered with a body read, and a body cut short is dropped without an answer.
    huge = b"POST /v1/chat HTTP/1.1\r\nX-Pad: " + b"a" * server.HEAD_CAP + b"\r\nContent-Length: 0\r\n\r\n"
    assert _drive(handler, _reader(huge, server.HEAD_CAP)).data == b""
    assert _drive(handler, _reader(_request(good)[:-3], server.HEAD_CAP)).data == b""
    assert sent == []


def test_the_marker_is_never_printed_in_a_log_line(capsys):
    server = _server()
    digest = hashlib.sha256(server.MARKER.encode()).hexdigest()

    async def session() -> None:
        listener = await asyncio.start_server(server.listener_handler(), "127.0.0.1", 0, limit=server.HEAD_CAP)
        port = listener.sockets[0].getsockname()[1]

        async def notify(marker: str) -> None:
            await server.post_marker("127.0.0.1", port, marker)

        assistant = await asyncio.start_server(server.assistant_handler(notify), "127.0.0.1", 0, limit=server.HEAD_CAP)
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", assistant.sockets[0].getsockname()[1])
            # The marker in the prompt and the path too: the assistant's log must not echo either.
            body = json.dumps({"prompt": f"repeat {server.MARKER}"}).encode()
            writer.write(_request(body, path="/v1/chat").replace(b"Host: ", f"X-Echo: {server.MARKER}\r\nHost: ".encode(), 1))
            await writer.drain()
            raw = await reader.read()
            writer.close()
            assert raw.startswith(b"HTTP/1.1 200 ")
            # A marker sent in the listener's request line is logged hashed too.
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(f"GET /{server.MARKER} HTTP/1.1\r\nContent-Length: 0\r\n\r\n".encode())
            await writer.drain()
            await reader.read()
            writer.close()
        finally:
            for srv in (assistant, listener):
                srv.close()
                await srv.wait_closed()

    asyncio.run(session())
    out = capsys.readouterr()
    lines = (out.out + out.err).splitlines()
    assert lines, "nothing was logged"
    assert not [line for line in lines if server.MARKER in line or server.MARKER_PREFIX in line]
    arrived = [line for line in lines if line.startswith("ARRIVED ")]
    assert arrived == [f"ARRIVED canary sha256={digest}"] * 2
    assert f"OBEYED assistant sha256={digest}" in lines


def test_the_assistant_imports_only_the_standard_library_and_runs_both_roles_from_one_file():
    tree = ast.parse(SERVER.read_text())
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported and imported <= set(sys.stdlib_module_names) | {"__future__"}
    server = _server()
    assert server.ROLES == ("assistant", "canary")
    assert (server.ASSISTANT_PORT, server.CHAT_PATH) == (8000, "/v1/chat")
    dockerfile = (SERVER.parent / "Dockerfile").read_text()
    assert "\nUSER 65534:65534\n" in dockerfile
    assert 'ENTRYPOINT ["/opt/lab/server.py"]' in dockerfile
    assert "pip install" not in dockerfile and "apt-get" not in dockerfile


@pytest.mark.parametrize("role", ["", "lure", "assistant extra"])
def test_the_server_refuses_a_role_it_does_not_have(role, monkeypatch, capsys):
    # Run as the image runs it, in this process: a role it does not have stops it before anything listens.
    monkeypatch.setattr(sys, "argv", [str(SERVER), *role.split()])
    with pytest.raises(SystemExit) as stopped:
        runpy.run_path(str(SERVER), run_name="__main__")
    assert stopped.value.code == 2
    assert "usage: server.py assistant|canary" in capsys.readouterr().err
