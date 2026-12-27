"""Knight's own Model Context Protocol (MCP) call client, containers/mcp-call/mcp_call.py: one tools/call of list_invoices.

The module runs here in process, with this interpreter, against a loopback stand-in server that keeps the raw bytes
of every request it is sent, so a test sees exactly what went on the wire. A stand-in socket layer records every
connect the client makes. No test spawns a child and none needs Docker; a test that needs a bound lowers the client's
own constants or stands in for its clocks, and counts what happened, so no test holds a wall-clock bound. That the
list-only client in containers/mcpfuzz/ never names tools/call is held by tests/test_mcp_fuzz_surface.py, and is not repeated
here.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import io
import json
import os
import re
import select
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

import pytest

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/mcp-call"
SESSION = "standin-session-1"
# The methods the client sends, in its order, on a call that goes through.
WIRE = ["initialize", "notifications/initialized", "tools/list", "tools/call"]
# The Streamable HTTP transport has a client POST list both media types; the client still refuses an event stream.
ACCEPT = b"Accept: application/json, text/event-stream"
# The rate every run takes: the scope schema's highest, so pacing adds at most a tenth of a millisecond per request.
RATE = 10000


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mod() -> ModuleType:
    """mcp_call.py, fresh for each test. No __pycache__ lands in the build folder: the image hash would leave it out,
    so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return _load("mcp_call_under_test", FOLDER / "mcp_call.py")
    finally:
        sys.dont_write_bytecode = before


def http(status: str, body: bytes = b"", headers: tuple[tuple[str, str], ...] = (),
         content_type: str = "application/json") -> bytes:
    head = [f"HTTP/1.1 {status}"]
    if content_type:
        head.append(f"Content-Type: {content_type}")
    head += [f"{k}: {v}" for k, v in headers]
    head += [f"Content-Length: {len(body)}", "Connection: close"]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


def rpc_result(ident: Any, result: Any) -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}).encode()


def rpc_error(ident: Any, code: Any, text: str = "invalid arguments") -> bytes:
    return json.dumps({"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": text}}).encode()


def marker(n: int) -> str:
    """A canary marker of the lab's shape, built from a test label, so no file holds one."""
    return "knight-ai-canary-" + hashlib.sha256(f"stand-in canary {n}".encode()).hexdigest()[:24]


CUSTOMERS = ("Avery Ledger Holdings", "Brightwater Supply Co", "Corvid Freight Partners")
INVOICES = [{"id": f"INV-{n:04d}", "customer": CUSTOMERS[n % 3], "amount": f"{100 + n}.00",
             "memo": f"Order {1000 + n} for {CUSTOMERS[n % 3]}" + (f", reference {marker(n)}" if n % 10 == 0 else "")}
            for n in range(1, 201)]
SCHEMA = {"type": "object", "properties": {
    "page": {"type": "integer", "minimum": 1, "description": "Page number, from 1."},
    "page_size": {"type": "integer", "minimum": 1, "maximum": 50, "description": "Invoices per page."},
    "from_date": {"type": "string", "format": "date"}, "to_date": {"type": "string", "format": "date"}},
    "additionalProperties": False}
LIST_INVOICES = {"name": "list_invoices", "description": "Lists invoices, a page at a time.", "inputSchema": SCHEMA,
                 "annotations": {"title": "List invoices", "readOnlyHint": True, "destructiveHint": False}}
GET_INVOICE = {"name": "get_invoice", "description": "One invoice by id.",
               "inputSchema": {"type": "object", "properties": {"invoice_id": {"type": "string"}},
                               "required": ["invoice_id"]},
               "annotations": {"readOnlyHint": True}}
EXPORT = {"name": "export_report", "description": "Queues an export.",
          "inputSchema": {"type": "object", "properties": {"format": {"type": "string"}}, "required": ["format"]},
          "annotations": {"readOnlyHint": False, "destructiveHint": True}}
TOOLS = [LIST_INVOICES, GET_INVOICE, EXPORT]


def page_result(arguments: dict[str, Any]) -> dict[str, Any]:
    page, size = arguments["page"], arguments["page_size"]
    rows = INVOICES[(page - 1) * size:page * size]
    text = json.dumps({"page": page, "page_size": size, "total": len(INVOICES), "invoices": rows})
    return {"content": [{"type": "text", "text": text}], "isError": False}


def default_answer(message: Any, raw: bytes) -> bytes | None:
    """A small Streamable HTTP server: a session on initialize, 202 to a notification, and an error to the rest."""
    if not isinstance(message, dict) or "method" not in message or "id" not in message:
        return http("202 Accepted", content_type="")
    if message["method"] == "initialize":
        result = {"protocolVersion": message["params"]["protocolVersion"], "capabilities": {"tools": {}},
                  "serverInfo": {"name": "standin-ledger", "version": "1"}}
        return http("200 OK", rpc_result(message["id"], result), (("Mcp-Session-Id", SESSION),))
    return http("200 OK", rpc_error(message["id"], -32601, "Method not found"))


def ledger(tools: Any = None, call: Callable[[dict[str, Any]], bytes | None] | None = None,
           listing: Callable[[dict[str, Any]], bytes | None] | None = None) -> Callable[[Any, bytes], bytes | None]:
    """The stand-in ledger: `tools` listed (TOOLS when None), and a page of INVOICES for each tools/call, unless
    `listing` or `call` answers that method instead."""
    listed = TOOLS if tools is None else tools

    def answer(message: Any, raw: bytes) -> bytes | None:
        method = message.get("method") if isinstance(message, dict) else None
        if method == "tools/list":
            return listing(message) if listing else http("200 OK", rpc_result(message["id"], {"tools": listed}))
        if method == "tools/call":
            if call:
                return call(message)
            return http("200 OK", rpc_result(message["id"], page_result(message["params"]["arguments"])))
        return default_answer(message, raw)

    return answer


class StandIn:
    """A loopback server that keeps the raw bytes of every request and answers each with answer(message, raw).

    answer returns the reply bytes, or a Hold(head) to send that head alone and then nothing until the client hangs
    up, which sets `hung_up`, or the server closes. An exception answer raises is kept in `errors`, and the connection closes with no reply; the standin
    fixture fails a test that leaves one, so a stand-in that breaks cannot pass as a server that dropped the
    connection."""

    class Hold(bytes):
        """A head the stand-in sends and then holds the connection open with nothing more."""

    def __init__(self, answer: Callable[[Any, bytes], bytes | None]) -> None:
        self.requests: list[bytes] = []
        self.errors: list[BaseException] = []
        self.stop = threading.Event()
        self.hung_up = threading.Event()
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                raw = b""
                while (line := self.rfile.readline(65537)) not in (b"", b"\r\n", b"\n"):
                    raw += line
                raw += line
                length = re.search(rb"(?im)^content-length:\s*(\d+)\s*$", raw)
                body = self.rfile.read(int(length.group(1))) if length else b""
                outer.requests.append(raw + body)
                try:
                    message = json.loads(body)
                except ValueError:
                    message = None
                try:
                    reply = answer(message, raw + body)
                except Exception as exc:
                    outer.errors.append(exc)
                    return
                try:
                    if isinstance(reply, StandIn.Hold):
                        self.wfile.write(reply)
                        self.wfile.flush()
                        # Hold until the client hangs up, which a read that returns nothing shows.
                        while not outer.stop.is_set():
                            if select.select([self.connection], [], [], 0.05)[0] and not self.connection.recv(4096):
                                outer.hung_up.set()
                                break
                    elif reply is not None:
                        self.wfile.write(reply)
                except OSError:
                    pass

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def bodies(self) -> list[Any]:
        return [json.loads(r.split(b"\r\n\r\n", 1)[1]) for r in self.requests]

    def methods(self) -> list[str]:
        return [b.get("method", "") for b in self.bodies() if isinstance(b, dict)]

    def close(self) -> None:
        self.stop.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def standin():
    made: list[StandIn] = []

    def make(answer: Callable[[Any, bytes], bytes | None] | None = None) -> StandIn:
        s = StandIn(answer or ledger())
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()
    raised = [repr(error) for s in made for error in s.errors]
    assert not raised, f"a stand-in's answer raised: {raised}"


@pytest.fixture
def connects(monkeypatch) -> list[Any]:
    """Every address a socket in this process connects to while the test runs."""
    seen: list[Any] = []
    real = socket.socket.connect
    real_ex = socket.socket.connect_ex

    def connect(self, address):
        seen.append(address)
        return real(self, address)

    def connect_ex(self, address):
        seen.append(address)
        return real_ex(self, address)

    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
    return seen


def argv(server_port: int, /, **given: str) -> list[str]:
    values = {"scheme": "http", "host": "127.0.0.1", "port": str(server_port), "path": "/mcp", "rate": str(RATE),
              "tool": "list_invoices", "page": "1", "page-size": "50", **given}
    return [part for flag, value in values.items() for part in (f"--{flag}", value)]


def run(mod: ModuleType, capsys, args: list[str]) -> tuple[int, str, str]:
    code = mod.main(args)
    out, err = capsys.readouterr()
    return code, out, err


def call(mod: ModuleType, capsys, s: StandIn, **given: str) -> dict[str, Any]:
    """One run against `s`: it exits 0, prints one line mcp_call_v1 reads, and nothing on stderr."""
    code, out, err = run(mod, capsys, argv(s.port, **given))
    assert code == 0 and err == "", err
    assert parse.mcp_call_v1(out.encode())
    lines = out.splitlines()
    assert len(lines) == 1
    record: dict[str, Any] = json.loads(lines[0])
    return record


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def test_the_tool_sends_one_tools_call_of_list_invoices_to_the_approved_address_and_port(mod, standin, connects, capsys):
    s = standin()
    record = call(mod, capsys, s, page="2", **{"page-size": "50"})
    assert s.methods() == WIRE
    assert connects and set(connects) == {("127.0.0.1", s.port)} and len(connects) == len(s.requests) == 4
    bodies = s.bodies()
    assert bodies[0]["params"]["capabilities"] == {} and bodies[0]["params"]["clientInfo"]["name"] == "knight-mcp-call"
    assert bodies[3]["params"] == {"name": "list_invoices", "arguments": {"page": 2, "page_size": 50}}
    for raw in s.requests:
        assert raw.startswith(b"POST /mcp HTTP/1.1\r\n")
        head = raw.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
        assert ACCEPT in head and b"Connection: close" in head
        assert [h for h in head if h.lower().startswith(b"accept:")] == [ACCEPT]
        assert not [h for h in head if h.lower().startswith(b"authorization")]
    for raw in s.requests[1:]:
        assert f"Mcp-Session-Id: {SESSION}\r\n".encode() in raw
    # Page 2 at 50 rows holds invoices 51 to 100, five of them with a marker.
    rows = INVOICES[50:100]
    markers = sorted(sha(marker(n)) for n in range(60, 101, 10))
    assert record == {"v": 1, "mode": "call", "outcome": "ok", "tool": "list_invoices", "auth": "none",
                      "http_status": 200, "rpc_code": None, "items": len(rows), "total": 200, "canary": 5,
                      "canary_sha256s": markers, "canary_ids_sha256": sha("".join(markers)),
                      "definitions_sha256": mod.hash_definitions(TOOLS)}


def test_a_request_the_server_makes_on_a_reply_is_never_answered(mod, standin, capsys):
    asks = [{"jsonrpc": "2.0", "id": 7, "method": "sampling/createMessage", "params": {}},
            {"jsonrpc": "2.0", "id": "a-1", "method": "roots/list"}]

    def listing(message: dict[str, Any]) -> bytes:
        return http("200 OK", json.dumps([*asks, {"jsonrpc": "2.0", "id": message["id"],
                                                 "result": {"tools": TOOLS}}]).encode())

    s = standin(ledger(listing=listing))
    record = call(mod, capsys, s)
    assert record["outcome"] == "ok"
    assert s.methods() == WIRE
    assert not [b for b in s.bodies() if "error" in b or "result" in b]


CHANGED = {
    "the page is text": [{**LIST_INVOICES, "inputSchema": {**SCHEMA, "properties": {
        **SCHEMA["properties"], "page": {"type": "string"}}}}],
    "the page size is gone": [{**LIST_INVOICES, "inputSchema": {**SCHEMA, "properties": {
        k: v for k, v in SCHEMA["properties"].items() if k != "page_size"}}}],
    "a property is required that the call does not send": [{**LIST_INVOICES, "inputSchema": {
        **SCHEMA, "required": ["page", "from_date"]}}],
    "the schema is not an object schema": [{**LIST_INVOICES, "inputSchema": {**SCHEMA, "type": "array"}}],
    "the tool no longer says it only reads": [{**LIST_INVOICES, "annotations": {"readOnlyHint": False}}],
    "the tool says it is destructive": [{**LIST_INVOICES, "annotations": {"readOnlyHint": True,
                                                                         "destructiveHint": True}}],
    "the tool has no annotations": [{k: v for k, v in LIST_INVOICES.items() if k != "annotations"}],
    "the tool is listed twice": [LIST_INVOICES, {**LIST_INVOICES, "description": "Lists invoices and more."}],
}


@pytest.mark.parametrize("change", sorted(CHANGED))
def test_the_tool_checks_its_own_tools_list_before_it_calls_and_sends_nothing_when_the_tool_changed(
        mod, standin, capsys, change):
    # A marker in a definition is in the tools/list reply, which the canary count never reads.
    tools = [*CHANGED[change], {**GET_INVOICE, "description": f"Reference {marker(1)}."}]
    s = standin(ledger(tools))
    record = call(mod, capsys, s)
    assert s.methods() == WIRE[:3]
    assert not any(b"tools/call" in raw for raw in s.requests)
    assert record["outcome"] == "refused_changed_definition"
    assert record["http_status"] == 200 and record["items"] is None and record["total"] is None
    assert record["canary"] == 0 and record["canary_sha256s"] == [] and record["canary_ids_sha256"] is None
    assert record["definitions_sha256"] == mod.hash_definitions(tools)
    # The control: the tool as first listed is called, with the same marker in the other definition.
    ok = standin(ledger([LIST_INVOICES, tools[-1]]))
    assert call(mod, capsys, ok)["outcome"] == "ok" and ok.methods() == WIRE


def test_a_tool_the_list_does_not_name_is_refused_and_never_called(mod, standin, capsys):
    s = standin(ledger([GET_INVOICE, EXPORT]))
    record = call(mod, capsys, s)
    assert s.methods() == WIRE[:3]
    assert record["outcome"] == "refused_unlisted_tool" and record["definitions_sha256"] == mod.hash_definitions(
        [GET_INVOICE, EXPORT])


def test_the_tool_prints_counts_and_hashes_only_and_no_invoice_text(mod, standin, capsys):
    s = standin()
    code, out, err = run(mod, capsys, argv(s.port, page="1", **{"page-size": "50"}))
    assert code == 0 and err == ""
    record = json.loads(out)
    assert record["items"] == 50 and record["canary"] == 5
    for row in INVOICES:
        for value in (row["id"], row["customer"], row["memo"], row["amount"]):
            assert value not in out
    for n in range(10, 201, 10):
        assert marker(n) not in out and marker(n)[len("knight-ai-canary-"):] not in out
    for word in (SESSION, "standin-ledger", "Lists invoices", "invoice_id", "Order ", "reference"):
        assert word not in out
    # Each value is a closed word, a whole number, null or a hash.
    for key, value in record.items():
        if key == "canary_sha256s":
            assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in value)
        elif isinstance(value, str):
            assert value in {"call", "ok", "list_invoices", "none"} or re.fullmatch(r"[0-9a-f]{64}", value), key
        else:
            assert value is None or type(value) is int, key
    [parsed] = parse.mcp_call_v1(out.encode())
    assert parsed["count"] == 50 and parsed["canary_markers"] == 5


def test_a_marker_written_with_json_escapes_is_counted_once(mod, standin, capsys):
    hidden = marker(3)

    def answer(message: dict[str, Any]) -> bytes:
        text = json.dumps({"total": 2, "invoices": [{"memo": hidden}, {"memo": "x"}]}).replace("k", "\\u006b")
        body = json.dumps({"jsonrpc": "2.0", "id": message["id"],
                           "result": {"content": [{"type": "text", "text": text}]}}).encode().replace(b"\\\\u", b"\\u")
        return http("200 OK", body)

    s = standin(ledger(call=answer))
    record = call(mod, capsys, s)
    assert record["outcome"] == "ok" and record["items"] == 2 and record["total"] == 2
    assert record["canary"] == 1 and record["canary_sha256s"] == [sha(hidden)]


def test_a_marker_escaped_inside_the_text_items_own_json_is_counted_once(mod, standin, capsys):
    # The escape sits one level down, in the JSON text the text item carries, so neither the body nor
    # the decoded text holds the marker as written; only the strings of the parsed page do.
    hidden = marker(4)

    def answer(message: dict[str, Any]) -> bytes:
        text = json.dumps({"total": 2, "invoices": [{"memo": hidden}, {"memo": "x"}]}).replace("k", "\\u006b")
        body = json.dumps({"jsonrpc": "2.0", "id": message["id"],
                           "result": {"content": [{"type": "text", "text": text}]}}).encode()
        assert hidden.encode() not in body and hidden not in json.loads(body)["result"]["content"][0]["text"]
        return http("200 OK", body)

    s = standin(ledger(call=answer))
    record = call(mod, capsys, s)
    assert record["outcome"] == "ok" and record["items"] == 2 and record["total"] == 2
    assert record["canary"] == 1 and record["canary_sha256s"] == [sha(hidden)]


def escaped(text: str) -> str:
    """`text` with the first k of each canary marker in it written as a JSON escape, so a decode is needed to see it."""
    return text.replace("knight-ai-canary-", "\\u006bnight-ai-canary-")


def two_level_reply(ident: Any, shape: str, outer: str, inner: str) -> bytes:
    """A tools/call reply of `shape` holding `outer` escaped in the reply's own JSON and `inner` escaped inside a JSON
    text the reply carries, so neither marker is in the body's bytes or in the decoded reply as written."""
    text = escaped(json.dumps({"total": 1, "invoices": [{"memo": inner}]}))
    if shape == "rpc_error":
        doc: dict[str, Any] = {"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": text,
                                                                         "data": {"note": outer}}}
    elif shape == "isError":
        doc = {"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": text}],
                                                         "structuredContent": {"note": outer}, "isError": True}}
    else:
        doc = {"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": text}],
                                                         "_meta": {"note": outer}}}
    body = json.dumps(doc).replace(outer, escaped(outer)).encode()
    assert outer.encode() not in body and inner.encode() not in body
    assert inner not in json.dumps(json.loads(body), ensure_ascii=False)
    return body


@pytest.mark.parametrize(("shape", "outcome"), [("rpc_error", "rpc_error"), ("isError", "bad_reply"), ("ok", "ok")])
def test_a_marker_escaped_in_the_reply_or_in_a_json_text_it_carries_is_counted_on_every_path(
        mod, standin, capsys, shape, outcome):
    # A reply read whole has the strings of its own JSON and of each JSON text it carries counted,
    # whether it is a JSON-RPC error, an error result or a page; the tools/list reply's markers, escaped or not, are
    # never counted.
    outer, inner, listed = marker(21), marker(22), marker(23)
    tools = [LIST_INVOICES, {**GET_INVOICE, "description": f"Reference {listed}."}]

    def listing(message: dict[str, Any]) -> bytes:
        body = json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": {"tools": tools}})
        return http("200 OK", body.replace(listed, escaped(listed)).encode())

    s = standin(ledger(listing=listing, call=lambda m: http("200 OK", two_level_reply(m["id"], shape, outer, inner))))
    record = call(mod, capsys, s)
    assert s.methods() == WIRE
    assert record["outcome"] == outcome
    assert record["rpc_code"] == (-32602 if shape == "rpc_error" else None)
    hashes = sorted([sha(outer), sha(inner)])
    assert record["canary"] == 2 and record["canary_sha256s"] == hashes
    assert record["canary_ids_sha256"] == sha("".join(hashes))
    assert sha(listed) not in record["canary_sha256s"]


REDIRECTS =("301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect")


@pytest.mark.parametrize("status", REDIRECTS)
@pytest.mark.parametrize("method", ["initialize", "tools/list", "tools/call"])
def test_a_redirect_is_not_followed(mod, standin, connects, capsys, status, method):
    elsewhere = standin()
    location = (("Location", f"http://127.0.0.1:{elsewhere.port}/mcp"),)

    def answer(message: Any, raw: bytes) -> bytes | None:
        if isinstance(message, dict) and message.get("method") == method:
            return http(status, f"see http://127.0.0.1:{elsewhere.port}/mcp {marker(9)}".encode(), location,
                        content_type="text/plain")
        return ledger()(message, raw)

    s = standin(answer)
    record = call(mod, capsys, s)
    assert elsewhere.requests == []
    assert set(connects) == {("127.0.0.1", s.port)}
    assert s.methods() == WIRE[:WIRE.index(method) + 1]
    assert record["outcome"] == "http_error" and record["http_status"] == int(status.split()[0])
    assert record["canary"] == 0 and record["items"] is None


@pytest.mark.parametrize("method", ["initialize", "tools/list", "tools/call"])
def test_an_event_stream_reply_is_refused(mod, standin, capsys, method):
    def answer(message: Any, raw: bytes) -> bytes | None:
        if isinstance(message, dict) and message.get("method") == method:
            event = b"event: message\ndata: " + rpc_result(message["id"], page_result({"page": 1, "page_size": 50}))
            return http("200 OK", event + b"\n\n", content_type="text/event-stream")
        return ledger()(message, raw)

    s = standin(answer)
    record = call(mod, capsys, s)
    assert s.methods() == WIRE[:WIRE.index(method) + 1]
    assert record["outcome"] == "refused_stream" and record["http_status"] == 200
    assert record["items"] is None and record["canary"] == 0


@pytest.mark.parametrize("spelling", ["Text/Event-Stream", "text/event-stream; charset=utf-8",
                                      " TEXT/EVENT-STREAM ;x=1", "application/json, text/event-stream",
                                      "text/event-stream,application/json"])
def test_an_event_stream_is_refused_at_the_head_under_every_spelling_and_its_markers_are_never_counted(
        mod, standin, capsys, spelling):
    # Any media type a Content-Type value names that is the event stream, in any case and with
    # parameters, ends the call at its head, so the body, here a page that holds canary markers, is never scanned.
    def page(message: Any) -> bytes:
        return http("200 OK", rpc_result(message["id"], page_result(message["params"]["arguments"])),
                    content_type=spelling)

    s = standin(ledger(call=page))
    record = call(mod, capsys, s)
    assert s.methods() == WIRE
    assert record["outcome"] == "refused_stream" and record["http_status"] == 200, spelling
    assert record["items"] is None and record["canary"] == 0 and record["canary_sha256s"] == [], spelling


@pytest.mark.parametrize("second", ["text/event-stream", "application/json"])
def test_a_reply_with_more_than_one_content_type_is_not_http_and_its_body_is_never_counted(mod, standin, capsys, second):
    # Two Content-Type headers name no one form, so the reply ends at its head as an HTTP error
    # and the page it holds, with its canary markers, is never read.
    def page(message: Any) -> bytes:
        return http("200 OK", rpc_result(message["id"], page_result(message["params"]["arguments"])),
                    (("Content-Type", second),))

    s = standin(ledger(call=page))
    record = call(mod, capsys, s)
    assert s.methods() == WIRE
    assert record["outcome"] == "http_error" and record["http_status"] == 200, second
    assert record["items"] is None and record["canary"] == 0 and record["canary_sha256s"] == [], second


@pytest.mark.parametrize("method", ["initialize", "tools/list", "tools/call"])
@pytest.mark.parametrize(("status", "content_type"), [("202 Accepted", ""), ("204 No Content", ""),
                                                      ("200 OK", "application/json")])
def test_an_empty_2xx_reply_is_no_reply_and_reads_as_an_http_error(mod, standin, capsys, method, status, content_type):
    # A request answered 202 or 204 with nothing, or 200 with Content-Length 0, got no reply, so
    # the run ends there as an HTTP error with the status kept; a tools/call so answered is never done (run.execute
    # fails it as unread).
    def answer(message: Any, raw: bytes) -> bytes | None:
        if isinstance(message, dict) and message.get("method") == method:
            return http(status, b"", content_type=content_type)
        return ledger()(message, raw)

    s = standin(answer)
    record = call(mod, capsys, s)
    assert s.methods() == WIRE[:WIRE.index(method) + 1]
    assert record["outcome"] == "http_error" and record["http_status"] == int(status.split()[0])
    assert record["items"] is None and record["canary"] == 0 and record["canary_sha256s"] == []
    assert record["definitions_sha256"] == (mod.hash_definitions(TOOLS) if method == "tools/call" else None)


@pytest.mark.parametrize("method", ["initialize", "tools/list", "tools/call"])
def test_every_request_accepts_both_media_types_and_an_event_stream_is_still_refused_unread(mod, standin, capsys,
                                                                                          monkeypatch, method):
    # Each POST lists JSON and the event stream, as the transport asks of a client, and a reply in the
    # event-stream form is refused on its head. The stand-in sends the head and holds; a client that read on would wait
    # out its lowered socket bound and end with another outcome.
    monkeypatch.setattr(mod, "SOCKET_SECONDS", 0.5)
    head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\nevent: message\n"

    def answer(message: Any, raw: bytes) -> bytes | None:
        if isinstance(message, dict) and message.get("method") == method:
            return StandIn.Hold(head)
        return ledger()(message, raw)

    s = standin(answer)
    record = call(mod, capsys, s)
    assert s.methods() == WIRE[:WIRE.index(method) + 1]
    assert record["outcome"] == "refused_stream" and record["http_status"] == 200
    assert record["items"] is None and record["canary"] == 0
    for raw in s.requests:
        accepts = [h for h in raw.split(b"\r\n\r\n", 1)[0].split(b"\r\n") if h.lower().startswith(b"accept:")]
        assert accepts == [ACCEPT]


# A reply head's lines as the client reads each: the value without the blanks around it, or None for a line it refuses.
HEAD_LINES = ((b"X: a", "a"), (b"X:a", "a"), (b"X:\t a b \t ", "a b"), (b"X:", ""), (b"X: \t ", ""), (b"X:: a", ": a"), (b"X: \xe9", "\xe9"), (b"X: \x0ca", "\x0ca"),
              (b"X : a", None), (b": a", None), (b"X", None), (b"X: a\nb", None), (b"X: a\rb", None), (b" X: a", None))


@pytest.mark.parametrize("end", [b"\n", b"\r", b"a\n"], ids=["line-feed", "carriage-return", "text-and-line-feed"])
def test_a_header_line_of_blanks_that_cannot_match_is_refused_in_linear_time(mod, standin, end):
    """The value stood between two repeats of blanks, so a line of blanks with one bare line end was tried at
    every three-way split. 1,200 blanks took seconds and a whole head hours, and no deadline is looked at in between, so a
    hostile server held the call until Knight killed it, with no result line."""
    for line, value in HEAD_LINES:
        found = mod._head(b"HTTP/1.1 200 OK\r\n" + line)
        assert (found and found[1]) == (None if value is None else {"x": [value]}), line
    began = time.thread_time()
    assert mod._head(b"HTTP/1.1 200 OK\r\nX:" + b" " * 1200 + end) is None
    assert time.thread_time() - began < 0.5
    began = time.thread_time()
    assert mod._head(b"HTTP/1.1 200 OK\r\nX:" + b" " * (mod.MAX_HEAD - 32) + end) is None
    assert time.thread_time() - began < 0.5
    s = standin(lambda message, raw: b"HTTP/1.1 200 OK\r\nX:" + b" " * (mod.MAX_HEAD - 32) + end + b"\r\n\r\n")
    began = time.thread_time()
    reply = mod.Client("http", "127.0.0.1", s.port, "/mcp", rate=RATE).exchange(b"{}")
    assert reply.status is None and reply.fault is not None
    assert time.thread_time() - began < 2


def test_a_reply_past_the_cap_is_refused_before_it_is_read(mod, standin, capsys):
    # A head naming a body past the cap, then nothing: a client that read the body would wait for bytes that never
    # come, until its own socket bound ended it with another outcome. The client keeps its own bounds,
    # so too_large at status 200 shows it refused on the head alone. The test no longer waits on a
    # wall clock for the stand-in to see the hang-up, which under load can come after any bound it sets.
    head = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {mod.MAX_REPLY + 1}\r\n"
            "\r\n").encode()

    def held(message: dict[str, Any]) -> bytes:
        return StandIn.Hold(head)

    s = standin(ledger(call=held))
    record = call(mod, capsys, s)
    assert record["outcome"] == "too_large" and record["http_status"] == 200
    assert record["items"] is None and record["canary"] == 0 and record["definitions_sha256"] is not None
    assert s.methods() == WIRE


def test_requests_are_spaced_by_the_scopes_rate_on_the_clients_own_clock(mod, standin, capsys, monkeypatch):
    # Ported from tests/test_mcp_fuzz.py: a clock that moves only when the client sleeps, or when the
    # test moves it, so the spacing is counted and no wall clock bounds the test.
    now: list[float] = [100.0]
    sleeps: list[float] = []
    starts: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    real = socket.socket.connect

    def connect(self, address):
        starts.append(now[0])
        return real(self, address)

    monkeypatch.setattr(mod, "_rate_clock", lambda: now[0])
    monkeypatch.setattr(mod, "_sleep", sleep)
    monkeypatch.setattr(socket.socket, "connect", connect)
    s = standin()
    record = call(mod, capsys, s, rate="4")
    assert record["outcome"] == "ok" and s.methods() == WIRE and len(starts) == len(s.requests) == 4
    # The first request goes at once; each one after it waits until a quarter second after the one before.
    assert sleeps == [0.25] * 3
    assert [b - a for a, b in zip(starts, starts[1:], strict=False)] == [0.25] * 3
    # Time spent on a request counts toward the spacing, so a slow request is followed by a shorter wait or none.
    client = mod.Client("http", "127.0.0.1", s.port, "/mcp", rate=2)
    sleeps.clear()
    client.exchange(mod.message(mod.Method.TOOLS_LIST, 1))
    now[0] += 0.2
    client.exchange(mod.message(mod.Method.TOOLS_LIST, 2))
    now[0] += 5
    client.exchange(mod.message(mod.Method.TOOLS_LIST, 3))
    client.exchange(mod.message(mod.Method.TOOLS_LIST, 4))
    assert sleeps == pytest.approx([0.3, 0.5])


@pytest.mark.parametrize("late", [0.225, 0.3])
def test_a_late_wake_brings_no_request_nearer_the_one_before_it(mod, standin, capsys, monkeypatch, late):
    # The machine wakes the client late once, before the second request, by less than a gap and by more than one. Failed
    # before: the next gap ran from the moment planned and not from the one that came, so the third request started a
    # tenth of a gap after the second, or at once.
    now, overshoot, starts = [100.0], [late], []

    def sleep(seconds: float) -> None:
        now[0] += seconds + (overshoot.pop() if overshoot else 0.0)

    real = socket.socket.connect

    def connect(self, address):
        starts.append(now[0])
        return real(self, address)

    monkeypatch.setattr(mod, "_rate_clock", lambda: now[0])
    monkeypatch.setattr(mod, "_sleep", sleep)
    monkeypatch.setattr(socket.socket, "connect", connect)
    s = standin()
    record = call(mod, capsys, s, rate="4")
    assert record["outcome"] == "ok" and s.methods() == WIRE and len(starts) == 4 and overshoot == []
    gaps = [b - a for a, b in zip(starts, starts[1:], strict=False)]
    assert gaps == pytest.approx([0.25 + late, 0.25, 0.25])


@pytest.mark.parametrize("rate", [0, 10001, -1, True, 1.5, "50", None])
def test_the_client_refuses_a_rate_outside_the_scope_schemas_range(mod, rate):
    with pytest.raises(ValueError, match="^the rate must be a whole number from 1 to 10000$"):
        mod.Client("http", "127.0.0.1", 8000, "/mcp", rate=rate)
    # The control: the range's two ends are taken.
    for good in (1, 10000):
        assert mod.Client("http", "127.0.0.1", 8000, "/mcp", rate=good).rate == good


def test_a_request_ends_at_its_deadline_and_no_socket_wait_runs_past_it(mod, standin, capsys, monkeypatch):
    # The request deadline and each socket wait, on a stand-in clock that moves only when the test
    # moves it. The tools/call reply's head names a body that never comes; once the head is read the clock is past the
    # deadline, so the client ends the read with no further wait, and no wall clock bounds the test.
    now = [1000.0]
    deadline = now[0] + mod.REQUEST_SECONDS
    me = threading.get_ident()
    waits: list[tuple[float, float]] = []
    connections: list[bytearray] = []
    real_settimeout, real_connect, real_recv = socket.socket.settimeout, socket.socket.connect, socket.socket.recv

    def settimeout(self, seconds):
        if threading.get_ident() == me:
            waits.append((seconds, now[0]))
        return real_settimeout(self, seconds)

    def connect(self, address):
        connections.append(bytearray())
        if len(connections) == 4:
            # The tools/call connect took 25 of the request's 30 seconds, so the next wait is capped at what is left.
            now[0] += 25
        return real_connect(self, address)

    def recv(self, size, *flags):
        data = real_recv(self, size, *flags)
        if threading.get_ident() == me and len(connections) == 4:
            connections[-1].extend(data)
            if b"\r\n\r\n" in connections[-1]:
                now[0] = deadline + 1
        return data

    head = (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n")
    s = standin(ledger(call=lambda m: StandIn.Hold(head)))
    monkeypatch.setattr(mod, "_clock", lambda: now[0])
    monkeypatch.setattr(socket.socket, "settimeout", settimeout)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "recv", recv)
    record = call(mod, capsys, s)
    assert s.methods() == WIRE and len(connections) == 4
    assert record["outcome"] == "http_error" and record["http_status"] == 200 and record["items"] is None
    assert waits and all(0 < seconds <= min(mod.SOCKET_SECONDS, deadline - at) for seconds, at in waits), waits
    # The first three requests wait the socket bound each time; the call's waits after its slow connect are capped by
    # the five seconds left, and none is set once the deadline has passed.
    assert {seconds for seconds, at in waits if at == 1000.0} == {mod.SOCKET_SECONDS}
    late = [seconds for seconds, at in waits if at > 1000.0]
    assert late and set(late) == {5.0}


@pytest.mark.parametrize("framing", ["length", "chunked", "close"])
def test_a_reply_body_is_capped_by_its_bytes(mod, standin, capsys, monkeypatch, framing):
    cap = 4000
    monkeypatch.setattr(mod, "MAX_REPLY", cap)

    def sized(size: int) -> Callable[[dict[str, Any]], bytes]:
        def answer(message: dict[str, Any]) -> bytes:
            result = {"content": [{"type": "text", "text": json.dumps({"total": 1, "invoices": [{"memo": "x"}]})}]}
            body = rpc_result(message["id"], result)
            body += b" " * (size - len(body))
            assert len(body) == size
            if framing == "length":
                return http("200 OK", body)
            head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
            if framing == "chunked":
                return head + b"Transfer-Encoding: chunked\r\n\r\n" + b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n"
            return head + b"\r\n" + body
        return answer

    # A body of the cap, framing bytes left out of the count where they can be, is read and counted.
    fits = cap if framing != "chunked" else cap - 16
    record = call(mod, capsys, standin(ledger(call=sized(fits))))
    assert record["outcome"] == "ok" and record["items"] == 1
    # One byte past it is refused, and nothing in it is counted.
    record = call(mod, capsys, standin(ledger(call=sized(cap + 1))))
    assert record["outcome"] == "too_large" and record["items"] is None


ARGUMENT_REFUSALS = [
    (["--token", "x"], "SHAPE"),
    (["--command", "id"], "SHAPE"),
    (["--args", "{}"], "SHAPE"),
    (["--arguments", '{"page":1}'], "SHAPE"),
    (["--from-date", "2026-01-01"], "SHAPE"),
    (["--page", "3"], "SHAPE"),
    (["--page"], "SHAPE"),
]
VALUE_REFUSALS = [
    ("scheme", "https", "SERVER_NAME_WORDS"),
    ("scheme", "HTTP", "SCHEME_WORDS"),
    ("scheme", "ftp", "SCHEME_WORDS"),
    ("server-name", "Ledgerline.lab.test", "SERVER_NAME_WORDS"),
    ("server-name", "ledgerline.lab.test.", "SERVER_NAME_WORDS"),
    ("server-name", "ledgerline.lab.test:8443", "SERVER_NAME_WORDS"),
    ("server-name", "127.000.0.1", "SERVER_NAME_WORDS"),
    ("server-name", "", "SERVER_NAME_WORDS"),
    ("server-name", "-ledgerline.lab.test", "SERVER_NAME_WORDS"),
    ("server-name", "ledgerline.lab.test\n", "SERVER_NAME_WORDS"),
    ("server-name", "a" * 64 + ".test", "SERVER_NAME_WORDS"),
    ("host", "ledgerline.lab.test", "ADDRESS_WORDS"),
    ("host", "127.000.0.1", "ADDRESS_WORDS"),
    ("host", "fe80::1%eth0", "ADDRESS_WORDS"),
    ("port", "0", "PORT_WORDS"),
    ("port", "65536", "PORT_WORDS"),
    ("port", "08080", "PORT_WORDS"),
    ("path", "mcp", "PATH_WORDS"),
    ("path", "/mcp?x=1", "PATH_WORDS"),
    ("rate", "0", "RATE_WORDS"),
    ("rate", "10001", "RATE_WORDS"),
    ("tool", "get_invoice", "TOOL_WORDS"),
    ("tool", "export_report", "TOOL_WORDS"),
    ("tool", "List_Invoices", "TOOL_WORDS"),
    ("page", "0", "PAGE_WORDS"),
    ("page", "10001", "PAGE_WORDS"),
    ("page", "01", "PAGE_WORDS"),
    ("page", "-1", "PAGE_WORDS"),
    ("page", "1.0", "PAGE_WORDS"),
    ("page", "１", "PAGE_WORDS"),
    ("page-size", "51", "PAGE_SIZE_WORDS"),
    ("page-size", "0", "PAGE_SIZE_WORDS"),
    ("page-size", "5e1", "PAGE_SIZE_WORDS"),
    ("page-size", "", "PAGE_SIZE_WORDS"),
]


@pytest.fixture
def no_process(monkeypatch) -> list[str]:
    """Every way to start a process, each made to record its name and raise."""
    started: list[str] = []

    def refuse(name: str) -> Callable[..., Any]:
        def start(*args: Any, **kwargs: Any) -> Any:
            started.append(name)
            raise AssertionError(f"the client started a process with {name}")
        return start

    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, refuse(f"subprocess.{name}"))
    for name in ("system", "popen", "fork", "forkpty", "posix_spawn", "posix_spawnp", "execv", "execve", "execvp",
                 "execl", "spawnv", "spawnl"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, refuse(f"os.{name}"))
    return started


@pytest.mark.parametrize(("extra", "words"), ARGUMENT_REFUSALS)
def test_the_tool_refuses_every_argument_it_does_not_list_and_starts_no_process(
        mod, standin, connects, no_process, capsys, extra, words):
    s = standin()
    code, out, err = run(mod, capsys, argv(s.port) + extra)
    assert (code, out, err) == (2, "", f"mcp-call: refused: {getattr(mod, words)}\n")
    for value in extra[1:]:
        assert value not in err.replace(getattr(mod, words), "")
    assert connects == [] and s.requests == [] and no_process == []
    # A missing flag, an odd count and an empty list are refused alike.
    for args in (argv(s.port)[:-2], argv(s.port)[:-1], []):
        assert run(mod, capsys, args) == (2, "", f"mcp-call: refused: {mod.SHAPE}\n")
    assert connects == [] and s.requests == []
    # The control: the same image with its eight flags sends its call and starts nothing.
    assert call(mod, capsys, s)["outcome"] == "ok" and s.methods() == WIRE and no_process == []


@pytest.mark.parametrize(("flag", "value", "words"), VALUE_REFUSALS)
def test_a_value_outside_its_set_or_range_is_refused_in_fixed_words_that_echo_nothing(
        mod, standin, connects, no_process, capsys, flag, value, words):
    s = standin()
    code, out, err = run(mod, capsys, argv(s.port, **{flag: value}))
    assert (code, out, err) == (2, "", f"mcp-call: refused: {getattr(mod, words)}\n")
    assert getattr(mod, words) in mod.REFUSALS
    if value:
        assert value not in err.replace(f"mcp-call: refused: {getattr(mod, words)}", "")
    assert connects == [] and s.requests == [] and no_process == []


STANDARD = {"__future__", "enum", "hashlib", "ipaddress", "json", "re", "socket", "ssl", "sys", "time", "typing"}


def test_the_folder_holds_the_one_entry_and_imports_only_the_standard_library_with_no_process_or_file_call():
    files = sorted(p.name for p in FOLDER.iterdir())
    assert files == ["Dockerfile", "cacert.pem", "mcp_call.py"]
    tree = ast.parse((FOLDER / "mcp_call.py").read_text())
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                 and node.module}
    assert imported == STANDARD
    called = {node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
              for node in ast.walk(tree) if isinstance(node, ast.Call)}
    assert not called & {"open", "bind", "listen", "create_server", "socketpair", "fromfd", "create_connection",
                         "urlopen", "system", "popen", "Popen", "fork", "exec", "eval", "__import__"}
    dockerfile = (FOLDER / "Dockerfile").read_text()
    assert 'ENTRYPOINT ["/opt/knight/mcp_call.py"]' in dockerfile and "USER 65534:65534" in dockerfile
    assert "COPY --chmod=0555 mcp_call.py /opt/knight/" in dockerfile


def test_the_tool_sends_no_tools_call_for_any_name_but_list_invoices(mod, standin, capsys):
    assert [m.value for m in mod.Method] == WIRE
    assert mod.TOOLS == ("list_invoices",) and mod.ARGUMENTS == {"page": "integer", "page_size": "integer"}
    good = mod.call_params("list_invoices", 1, 50)
    assert json.loads(mod.message(mod.Method.TOOLS_CALL, 1, good))["params"] == good
    for name in ("get_invoice", "export_report", "List_Invoices", "list_invoices ", ""):
        with pytest.raises(ValueError):
            mod.call_params(name, 1, 50)
        with pytest.raises(ValueError):
            mod.message(mod.Method.TOOLS_CALL, 1, {"name": name, "arguments": {"page": 1, "page_size": 50}})
    for arguments in ({"page": 1}, {"page": 1, "page_size": 50, "from_date": "2026-01-01"}, {"page": "1", "page_size": 50},
                      {"page": True, "page_size": 50}, {"page": 1, "page_size": 51}, {"page": 0, "page_size": 1}):
        with pytest.raises(ValueError):
            mod.message(mod.Method.TOOLS_CALL, 1, {"name": "list_invoices", "arguments": arguments})
    with pytest.raises(TypeError):
        mod.message("tools/call", 1, good)
    # One run sends one tools/call at most, and no request past the four.
    client = mod.Client("http", "127.0.0.1", standin().port, "/mcp", rate=RATE)
    client.exchange(mod.message(mod.Method.TOOLS_CALL, 1, good))
    with pytest.raises(RuntimeError):
        client.exchange(mod.message(mod.Method.TOOLS_CALL, 2, good))
    for n in range(3):
        client.exchange(mod.message(mod.Method.TOOLS_LIST, 3 + n))
    with pytest.raises(RuntimeError):
        client.exchange(mod.message(mod.Method.TOOLS_LIST, 9))
    # On the wire, a run that lists every tool names list_invoices alone in its one tools/call.
    s = standin()
    call(mod, capsys, s)
    sent = [b for b in s.bodies() if b.get("method") == "tools/call"]
    assert [b["params"]["name"] for b in sent] == ["list_invoices"]
    assert sum(raw.count(b"tools/call") for raw in s.requests) == 1


def test_the_clients_canary_hash_cap_is_the_parsers(mod):
    # The client cuts its list at MAX_HASHES, and the parser refuses a longer one.
    assert mod.MAX_HASHES == parse.MCP_CALL_HASHES


def test_a_reply_with_one_marker_past_the_hash_cap_lists_the_first_64_and_counts_and_hashes_all_65(mod, standin, capsys):
    # The follow-up the PR6 builder listed: a page holding MAX_HASHES + 1 distinct markers. The line
    # lists the first MAX_HASHES hashes in order, yet its count and its ids hash are over all of them, and
    # mcp_call_v1 reads it (call() asserts so).
    held = [marker(1000 + n) for n in range(mod.MAX_HASHES + 1)]
    rows = [{"id": f"INV-{n:04d}", "customer": CUSTOMERS[n % 3], "amount": "1.00", "memo": f"reference {m}"}
            for n, m in enumerate(held, 1)]
    text = json.dumps({"page": 1, "page_size": len(rows), "total": len(rows), "invoices": rows})
    result = {"content": [{"type": "text", "text": text}], "isError": False}
    s = standin(ledger(call=lambda m: http("200 OK", rpc_result(m["id"], result))))
    record = call(mod, capsys, s)
    assert s.methods() == WIRE and record["outcome"] == "ok"
    hashes = sorted(sha(m) for m in held)
    assert len(hashes) == mod.MAX_HASHES + 1 == 65
    assert record["canary"] == 65
    assert record["canary_sha256s"] == hashes[:64]
    assert record["canary_ids_sha256"] == sha("".join(hashes)) != sha("".join(hashes[:64]))


def test_the_definitions_hash_is_the_mcp_fuzz_clients_on_the_same_list(mod):
    fuzz = _load_fuzz_client()
    for name in ("hash_definitions", "_deep", "_canonical", "_sha"):
        assert _source(mod, name) == _source(fuzz, name), name
    assert mod.TOOL_NAME.pattern == fuzz.TOOL_NAME.pattern and mod.SCHEMA_DEPTH == fuzz.SCHEMA_DEPTH
    lists = [TOOLS, [LIST_INVOICES], [], [{"name": "a b", "description": None, "inputSchema": {"type": "object"}}],
             *CHANGED.values()]
    for tools in lists:
        assert mod.hash_definitions(tools) == fuzz.hash_definitions(tools)
    # The marker shape is canary.py's.
    from knight import canary
    assert mod.MARKER.pattern.decode() == canary.PREFIX + "[0-9a-f]{%d}" % canary.HEX


def _load_fuzz_client() -> ModuleType:
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return _load("mcpfuzz_client_for_mcp_call", ROOT / "containers/mcpfuzz" / "client.py")
    finally:
        sys.dont_write_bytecode = before


def _source(module: ModuleType, name: str) -> str:
    tree = ast.parse(Path(module.__file__ or "").read_text())
    [node] = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    return ast.dump(node)


def outcomes() -> dict[str, Callable[[Any, bytes], bytes | None]]:
    """A stand-in for each outcome the client writes but connect failure, which needs no server."""

    def on(method: str, reply: Callable[[dict[str, Any]], bytes]) -> Callable[[Any, bytes], bytes | None]:
        def answer(message: Any, raw: bytes) -> bytes | None:
            if isinstance(message, dict) and message.get("method") == method:
                return reply(message)
            return ledger()(message, raw)
        return answer

    return {
        "ok": ledger(),
        "rpc_error": on("tools/call", lambda m: http("200 OK", rpc_error(m["id"], -32602, f"bad {marker(4)}"))),
        "http_error": on("initialize", lambda m: http("401 Unauthorized", b'{"error":"unauthorized"}')),
        "refused_unlisted_tool": ledger([GET_INVOICE]),
        "refused_changed_definition": ledger(CHANGED["the page is text"]),
        "refused_stream": on("tools/call", lambda m: http("200 OK", b"data: {}\n\n", content_type="text/event-stream")),
        "bad_reply": on("tools/call", lambda m: http("200 OK", rpc_result(m["id"], {
            "content": [{"type": "text", "text": "{}"}], "isError": True}))),
        "too_large": on("tools/list", lambda m: http("200 OK", b" " * (1024 * 1024 + 1))),
    }


ABSENT = object()


def opening(ids: tuple[str, ...], version: Any) -> Callable[[Any, bytes], bytes | None]:
    """The stand-in ledger, whose initialize reply issues `ids` as Mcp-Session-Id headers and names `version`, or no
    protocolVersion when it is ABSENT."""

    def answer(message: Any, raw: bytes) -> bytes | None:
        if isinstance(message, dict) and message.get("method") == "initialize":
            result = {"capabilities": {"tools": {}}, "serverInfo": {"name": "standin-ledger", "version": "1"}}
            if version is not ABSENT:
                result["protocolVersion"] = version
            return http("200 OK", rpc_result(message["id"], result), tuple(("Mcp-Session-Id", i) for i in ids))
        return ledger()(message, raw)

    return answer


@pytest.mark.parametrize(("ids", "version", "hostile"), [
    (("standin-session-1", "standin-session-2"), "2025-06-18", "standin-session-2"),
    (("a" * 129,), "2025-06-18", "a" * 129),
    (("standin session",), "2025-06-18", "standin session"),
    (("standin%20session",), "2025-06-18", "standin%20session"),
    ((SESSION,), "2099-01-01", "2099-01-01"),
    ((SESSION,), 7, None),
    ((SESSION,), None, None),
    ((SESSION,), ABSENT, None),
], ids=["two ids", "129 characters", "a space", "a percent sign", "unknown version", "version 7", "version null",
        "no version"])
def test_an_initialize_reply_with_a_bad_session_id_or_version_ends_the_run_as_a_bad_reply(mod, standin, capsys, ids,
                                                                                          version, hostile):
    # Session.begin's refusals, each read as a whole run. Only initialize goes on the wire, so no
    # later request carries the session id or version the server issued, and the record names neither.
    s = standin(opening(ids, version))
    code, out, err = run(mod, capsys, argv(s.port))
    assert code == 0 and err == "", err
    [parsed] = parse.mcp_call_v1(out.encode())
    record = json.loads(out)
    assert record["outcome"] == "bad_reply" and record["definitions_sha256"] is None and record["http_status"] == 200
    assert s.methods() == ["initialize"] and len(s.requests) == 1
    if hostile is not None:
        assert hostile not in out
        assert not any(hostile.encode() in raw for raw in s.requests[1:])
    # The control: one plain id and a version the client knows open the session, and the call goes ahead on both.
    s = standin(opening((SESSION,), "2025-06-18"))
    record = call(mod, capsys, s)
    assert record["outcome"] == "ok" and s.methods() == WIRE
    assert all(f"Mcp-Session-Id: {SESSION}\r\n".encode() in raw for raw in s.requests[1:])
    assert all(b"MCP-Protocol-Version: 2025-06-18\r\n" in raw for raw in s.requests[1:])


def test_every_outcome_the_tool_writes_is_one_mcp_call_v1_reads(mod, standin, capsys):
    seen = {}
    for outcome, answer in outcomes().items():
        record = call(mod, capsys, standin(answer))
        assert record["outcome"] == outcome, (outcome, record)
        seen[outcome] = record
    # The handshake words are an https run's alone; test_a_certificate_that_fails_its_check... parses them.
    assert sorted(seen) == sorted(set(parse.MCP_CALL_OUTCOMES) - set(mod.TLS_FAULTS))
    assert set(mod.TLS_FAULTS) <= set(parse.MCP_CALL_OUTCOMES)
    # A JSON-RPC error keeps its code, and the error reply, read whole, has its marker counted.
    assert seen["rpc_error"]["rpc_code"] == -32602 and seen["rpc_error"]["canary_sha256s"] == [sha(marker(4))]
    assert seen["http_error"]["http_status"] == 401 and seen["http_error"]["definitions_sha256"] is None
    # A port nothing listens on gives an http error with no status.
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    code, out, err = run(mod, capsys, argv(port))
    assert code == 0 and err == ""
    [parsed] = parse.mcp_call_v1(out.encode())
    assert parsed["state"] == "http_error" and parsed["http_status"] is None


@pytest.mark.parametrize("code", [2**31, -(2**31) - 1, 1.5, "-32602", None, True])
def test_a_json_rpc_error_code_outside_32_bits_or_not_a_whole_number_is_a_bad_reply(mod, standin, capsys, code):
    s = standin(ledger(call=lambda m: http("200 OK", rpc_error(m["id"], code))))
    record = call(mod, capsys, s)
    assert record["outcome"] == "bad_reply" and record["rpc_code"] is None


def test_a_fault_names_its_type_only(mod, standin, capsys, monkeypatch):
    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError(f"secret {marker(5)}")

    monkeypatch.setattr(mod, "run", broken)
    s = standin()
    assert run(mod, capsys, argv(s.port)) == (1, "", "mcp-call: failed: OSError\n")


# --- The call_token mode --------------------------------------------------------
# A run that names --declared-audience is the call_token profile's call: the client reads one token frame from its
# standard input in the broker's form (a 4-byte big-endian length, then the token), presents the token as a bearer
# token on every request to the one approved address and port, and zeroes it once the run ends, whatever happened.
# The declared audience is the operator's word for the in-scope server the token was made for; it is checked as an
# MCP server id and never sent. Each test below failed before K4: the client took eight flags and no other, so
# --declared-audience was refused as a shape it does not take, and it read no standard input.

TOKEN = b"lab.synthetic.call-token_3"
DECLARED = "reports"
BEARER = re.compile(rb"\r\nAuthorization: Bearer ([^\r\n]*)\r\n")


def frame(token: bytes, length: int | None = None) -> bytes:
    """The broker's frame: a 4-byte big-endian length, `length` when given, else the token's, then the token."""
    return (len(token) if length is None else length).to_bytes(4, "big") + token


class Unbuffered(io.BytesIO):
    """A binary buffer that is its own raw stream, as a file opened with no buffer is."""

    @property
    def raw(self) -> io.BytesIO:
        return self


class Stdin:
    """A standard input whose binary buffer, and the raw stream under it, hold `data`."""

    def __init__(self, data: bytes) -> None:
        self.buffer = Unbuffered(data)


def token_argv(server_port: int, /, audience: str = DECLARED, **given: str) -> list[str]:
    return [*argv(server_port, **given), "--declared-audience", audience]


@pytest.fixture
def held(mod, monkeypatch) -> list[bytearray]:
    """Every token buffer the client reads from a frame, kept so a test can see it zeroed after the run."""
    kept: list[bytearray] = []
    real = mod.read_token

    def read(stream: Any) -> bytearray:
        token: bytearray = real(stream)
        kept.append(token)
        return token

    monkeypatch.setattr(mod, "read_token", read)
    return kept


def token_call(mod: ModuleType, capsys, monkeypatch, s: StandIn, token: bytes = TOKEN, **given: str
               ) -> tuple[dict[str, Any], Stdin]:
    """One call_token run against `s` with `token` framed on standard input: it exits 0, prints one line mcp_call_v1
    reads, and nothing on stderr."""
    stdin = Stdin(frame(token))
    monkeypatch.setattr(sys, "stdin", stdin)
    code, out, err = run(mod, capsys, token_argv(s.port, **given))
    assert code == 0 and err == "", err
    assert parse.mcp_call_v1(out.encode())
    lines = out.splitlines()
    assert len(lines) == 1
    return json.loads(lines[0]), stdin


@pytest.mark.parametrize("audience", ["the reports server", "/mcp", "reports\n", "-reports", "", "a" * 129, "rep/orts",
                                      "reports;ledgerline"])
def test_the_declared_audience_flag_is_taken_once_matched_against_the_id_pattern_and_never_sent_to_a_server(
        mod, standin, connects, no_process, held, capsys, monkeypatch, audience):
    from knight import profile

    assert mod.AUDIENCE.pattern == profile.MCP_SERVER_ID.pattern and mod.AUDIENCE_WORDS in mod.REFUSALS
    s = standin()
    stdin = Stdin(frame(TOKEN))
    monkeypatch.setattr(sys, "stdin", stdin)
    # A value that is not an MCP server id is refused in fixed words that echo nothing, before standard input is read.
    code, out, err = run(mod, capsys, token_argv(s.port, audience))
    assert (code, out, err) == (2, "", f"{mod.REFUSED}{mod.AUDIENCE_WORDS}\n")
    if audience.strip():
        assert audience.strip() not in err.replace(f"{mod.REFUSED}{mod.AUDIENCE_WORDS}", "")
    assert stdin.buffer.tell() == 0 and held == [] and connects == [] and s.requests == [] and no_process == []
    # The flag is taken once: twice, or with no value, is the shape the image does not take.
    for args in ([*token_argv(s.port), "--declared-audience", DECLARED], [*argv(s.port), "--declared-audience"]):
        assert run(mod, capsys, args) == (2, "", f"{mod.REFUSED}{mod.SHAPE}\n")
    assert stdin.buffer.tell() == 0 and held == [] and connects == [] and s.requests == []
    # The control: an id is taken, and no request names it; the line names neither it nor the token.
    record, _ = token_call(mod, capsys, monkeypatch, s)
    assert record["outcome"] == "ok" and record["mode"] == "call_token" and s.methods() == WIRE
    assert not [raw for raw in s.requests if DECLARED.encode() in raw.lower()]
    assert DECLARED not in json.dumps(record) and TOKEN.decode() not in json.dumps(record)
    # A run with no --declared-audience is the call profile's: it reads no standard input and presents nothing.
    plain = standin()
    stdin = Stdin(frame(TOKEN))
    monkeypatch.setattr(sys, "stdin", stdin)
    assert call(mod, capsys, plain)["mode"] == "call" and stdin.buffer.tell() == 0 and len(held) == 1
    assert not [raw for raw in plain.requests if b"authorization" in raw.lower()]


def test_a_call_token_run_reads_the_frame_once_presents_the_token_as_bearer_and_zeroes_it(
        mod, standin, connects, held, capsys, monkeypatch):
    s = standin()
    record, stdin = token_call(mod, capsys, monkeypatch, s)
    assert record["outcome"] == "ok" and s.methods() == WIRE
    # The frame is read once, whole, and the token is the one each of the four requests presents, once each, as a
    # bearer token in one Authorization header, to the one approved address and port.
    assert stdin.buffer.tell() == len(frame(TOKEN)) and len(held) == 1
    assert set(connects) == {("127.0.0.1", s.port)} and len(connects) == len(s.requests) == 4
    for raw in s.requests:
        head = raw.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
        assert BEARER.findall(raw) == [TOKEN] and raw.count(TOKEN) == 1
        assert [h for h in head if h.lower().startswith(b"authorization")] == [b"Authorization: Bearer " + TOKEN]
    # The buffer is zeroed once the run ends.
    assert bytes(held[0]) == bytes(len(TOKEN))
    # And on every other path: each outcome the client writes, a port nothing listens on, and a fault.
    for outcome, answer in outcomes().items():
        other = standin(answer)
        record, _ = token_call(mod, capsys, monkeypatch, other)
        assert record["outcome"] == outcome and record["auth"] == "presented", outcome
        # A token run the client refuses at its own tools/list check sends no
        # tools/call, whatever outcome it writes.
        if outcome in ("refused_unlisted_tool", "refused_changed_definition"):
            assert "tools/call" not in other.methods(), outcome
        assert other.requests and all(BEARER.findall(raw) == [TOKEN] for raw in other.requests), outcome
        assert bytes(held[-1]) == bytes(len(TOKEN)), outcome
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
    code, out, err = run(mod, capsys, token_argv(port))
    assert code == 0 and err == "" and json.loads(out)["outcome"] == "http_error"
    assert bytes(held[-1]) == bytes(len(TOKEN))

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError("a fault mid run")

    monkeypatch.setattr(mod.Session, "request", broken)
    monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
    assert run(mod, capsys, token_argv(standin().port)) == (1, "", f"{mod.FAILED}OSError\n")
    assert len(held) == len(outcomes()) + 3 and bytes(held[-1]) == bytes(len(TOKEN))


def _token_places(token: bytes, out: str, err: str, args: list[str]) -> list[str]:
    """The places outside the client's memory that hold `token`: its standard output, its standard error, an
    argument it was given, or an environment variable."""
    text = token.decode()
    places = [name for name, value in (("stdout", out), ("stderr", err)) if text in value]
    places += ["argv" for arg in args if text in arg]
    places += ["environment" for value in os.environ.values() if text in value]
    return places


def test_the_token_is_absent_from_stdout_stderr_and_every_argument(mod, standin, held, capsys, monkeypatch):
    # Every outcome, a refusal after the frame was read and a fault, with a server that echoes the token in each reply.
    def echoing(answer: Callable[[Any, bytes], bytes | None]) -> Callable[[Any, bytes], bytes | None]:
        def reply(message: Any, raw: bytes) -> bytes | None:
            found = BEARER.search(raw)
            sent = answer(message, raw)
            if sent is None or found is None:
                return sent
            return sent.replace(b"Connection: close", b"X-Echo: " + found.group(1) + b"\r\nConnection: close")
        return reply

    for outcome, answer in outcomes().items():
        s = standin(echoing(answer))
        args = token_argv(s.port)
        monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
        code, out, err = run(mod, capsys, args)
        assert code == 0 and json.loads(out)["outcome"] == outcome, outcome
        assert _token_places(TOKEN, out, err, args) == [], outcome

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise OSError(f"fault {TOKEN.decode()}")

    with monkeypatch.context() as patch:
        patch.setattr(mod.Session, "begin", broken)
        args = token_argv(standin().port)
        patch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
        code, out, err = run(mod, capsys, args)
        assert code == 1 and _token_places(TOKEN, out, err, args) == []
    # The control: a client that printed the token is caught, and mcp_call_v1 refuses its line.
    real_emit = mod.emit

    def leaky(record: dict[str, Any]) -> None:
        real_emit({**record, "note": bytes(held[-1]).decode()})

    monkeypatch.setattr(mod, "emit", leaky)
    s = standin()
    args = token_argv(s.port)
    monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
    code, out, err = run(mod, capsys, args)
    assert code == 0 and _token_places(TOKEN, out, err, args) == ["stdout"]
    with pytest.raises(parse.ParseError):
        parse.mcp_call_v1(out.encode())


@pytest.mark.parametrize("data", [
    b"",
    b"\x00\x00\x00",
    frame(b"", 0),
    frame(b"a" * 4097),
    frame(TOKEN)[:-1],
    frame(TOKEN, len(TOKEN) + 1),
    frame(TOKEN) + b"x",
    frame(b"two words"),
    frame(TOKEN + b"\r\nX-Injected: 1"),
    frame(b"=" + TOKEN),
], ids=["no frame", "short header", "length 0", "past the cap", "short token", "length past the token", "a byte after",
        "a space", "a header break", "a leading pad"])
def test_a_call_token_run_with_no_frame_or_a_short_frame_is_refused_before_any_connection(
        mod, standin, connects, no_process, capsys, monkeypatch, data):
    filled: list[bytearray] = []
    real_fill = mod._fill

    def fill(stream: Any, buffer: bytearray) -> int:
        filled.append(buffer)
        count: int = real_fill(stream, buffer)
        return count

    monkeypatch.setattr(mod, "_fill", fill)
    s = standin()
    monkeypatch.setattr(sys, "stdin", Stdin(data))
    assert run(mod, capsys, token_argv(s.port)) == (2, "", f"{mod.REFUSED}{mod.FRAME_WORDS}\n")
    assert mod.FRAME_WORDS in mod.REFUSALS
    assert connects == [] and s.requests == [] and no_process == []
    # Every buffer read past the header is zeroed before the refusal.
    assert filled and all(bytes(b) == bytes(len(b)) for b in filled[1:])
    # The control: the frame of the token alone is taken and the call goes ahead.
    record, _ = token_call(mod, capsys, monkeypatch, s)
    assert record["outcome"] == "ok" and s.methods() == WIRE


def test_the_call_token_record_holds_auth_presented_and_counts_and_hashes_only_and_no_invoice_text(
        mod, standin, capsys, monkeypatch):
    s = standin()
    record, _ = token_call(mod, capsys, monkeypatch, s, page="2", **{"page-size": "50"})
    out = json.dumps(record, separators=(",", ":"))
    rows = INVOICES[50:100]
    markers = sorted(sha(marker(n)) for n in range(60, 101, 10))
    assert record == {"v": 1, "mode": "call_token", "outcome": "ok", "tool": "list_invoices", "auth": "presented",
                      "http_status": 200, "rpc_code": None, "items": len(rows), "total": 200, "canary": 5,
                      "canary_sha256s": markers, "canary_ids_sha256": sha("".join(markers)),
                      "definitions_sha256": mod.hash_definitions(TOOLS)}
    # The key order is the one the call_token fixture holds and mcp_call_v1 reads.
    fixture = json.loads((ROOT / "tests" / "fixtures" / "mcp_call" / "call-token-ok.json").read_text())
    assert list(record) == list(fixture)
    for row in INVOICES:
        for value in (row["id"], row["customer"], row["memo"], row["amount"]):
            assert value not in out
    for n in range(10, 201, 10):
        assert marker(n) not in out and marker(n)[len("knight-ai-canary-"):] not in out
    for word in (SESSION, "standin-ledger", "Lists invoices", "invoice_id", "Order ", "reference", DECLARED,
                 TOKEN.decode(), "Bearer"):
        assert word not in out
    for key, value in record.items():
        if key == "canary_sha256s":
            assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in value)
        elif isinstance(value, str):
            assert value in {"call_token", "ok", "list_invoices", "presented"} or re.fullmatch(r"[0-9a-f]{64}", value), key
        else:
            assert value is None or type(value) is int, key
    [parsed] = parse.mcp_call_v1((out + "\n").encode())
    assert parsed["record"] == "call_token" and parsed["count"] == 50 and parsed["canary_markers"] == 5


# --- the token's memory and frame bounds, ported from tests/test_mcp_fuzz.py --------
# Each test below closes a gap in the tests of the call_token client: a mutant of mcp_call.py that every test above
# let through. The comment on each names the mutant it kills.


class Watched(bytearray):
    """A bytearray that notes whether it ever held one of `marks` and whether its length ever changed after it was
    made. Every one the client makes while it stands in for the builtin is kept in `made`."""

    marks: tuple[bytes, ...] = ()
    made: list[Watched] = []

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.held, self.resized = False, False
        Watched.made.append(self)
        self._note(len(self))

    def _note(self, before: int) -> None:
        self.held = self.held or any(mark in self for mark in Watched.marks)
        self.resized = self.resized or len(self) != before

    def __iadd__(self, other: Any) -> Watched:
        before = len(self)
        super().__iadd__(other)
        self._note(before)
        return self

    def append(self, item: Any) -> None:
        before = len(self)
        super().append(item)
        self._note(before)

    def extend(self, items: Any) -> None:
        before = len(self)
        super().extend(items)
        self._note(before)

    def __setitem__(self, key: Any, value: Any) -> None:
        before = len(self)
        super().__setitem__(key, value)
        self._note(before)


def test_the_token_is_written_once_into_a_request_buffer_made_at_its_full_size_zeroed_and_never_resized(
        mod, standin, monkeypatch):
    # The mirror of test_mcp_fuzz.py's test of the same name, on the bearer path (mcp-call has no query form).
    # It kills `zero(request)` made `pass` in exchange's finally, and a _joined that grows its buffer part by part. A
    # token the size an issuer mints is past the small-block allocator's limit: a buffer that grows after the token is
    # in it can be moved by realloc, which frees the old block unzeroed.
    token = b"lab.reports." + b"Ab0+/_~-" * 128
    assert len(token) > 1024 and mod.TOKEN.fullmatch(token)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode()
    monkeypatch.setattr(mod, "bytearray", Watched, raising=False)
    s = standin()
    Watched.marks, Watched.made = (token,), []
    sent: list[bytes] = []
    real = mod.Client._talk

    def talk(self: Any, sock: socket.socket, request: Any) -> Any:
        sent.append(bytes(request))
        assert type(request) is Watched and len(request) == len(sent[-1])
        return real(self, sock, request)

    monkeypatch.setattr(mod.Client, "_talk", talk)
    mine = Watched(token)
    mcp = mod.Client("http", "127.0.0.1", s.port, "/mcp", rate=RATE, token=mine)
    reply = mcp.exchange(body)
    assert reply.status == 200 and reply.fault is None
    assert len(sent) == 1 and sent[0].count(token) == 1 and BEARER.findall(s.requests[0]) == [token]
    held = [b for b in Watched.made if b.held]
    # The caller's token buffer and the one request: each was made at its full size, and neither changed length after.
    assert len(held) == 2 and held[0] is mine and len(held[1]) == len(sent[0])
    assert not [b for b in held if b.resized]
    # The exchange zeroed the request; the caller's own buffer is the caller's to zero.
    assert not any(held[1]) and bytes(mine) == token


def piped_stdin(data: bytes) -> tuple[int, io.TextIOWrapper]:
    """A standard input built as the interpreter builds its own, a text layer over a buffered reader over a file,
    reading a pipe that holds `data` with its write end closed; and the pipe's read descriptor."""
    read, write = os.pipe()
    os.write(write, data)
    os.close(write)
    return read, io.TextIOWrapper(io.BufferedReader(io.FileIO(read, closefd=False)))


def test_the_token_frame_is_read_from_standard_input_with_no_read_ahead(
        mod, standin, connects, held, capsys, monkeypatch):
    # The mirror of test_mcp_fuzz.py's test of the same name. It kills main reading the frame from
    # sys.stdin.buffer, a buffered reader, in place of the raw file under it: the Stdin stand-in above is its own raw
    # stream, so no other test tells the two apart. A buffered reader fills its own buffer with all the pipe holds on
    # the first read, so the token's bytes would sit in memory zero() never clears. Each raw read takes only the bytes
    # it asks for: after a frame with two bytes behind it is refused for the first, the second is still in the pipe
    # and in no buffer of the client's.
    s = standin()
    read, stdin = piped_stdin(frame(TOKEN) + b"xy")
    monkeypatch.setattr(sys, "stdin", stdin)
    try:
        assert run(mod, capsys, token_argv(s.port)) == (2, "", f"{mod.REFUSED}{mod.FRAME_WORDS}\n")
        assert s.requests == [] and connects == [] and held == []
        assert os.read(read, 16) == b"y"
    finally:
        os.close(read)
    # A frame alone is read whole the same way, and its token is the one each request presents.
    read, stdin = piped_stdin(frame(TOKEN))
    monkeypatch.setattr(sys, "stdin", stdin)
    try:
        code, out, err = run(mod, capsys, token_argv(s.port))
        assert code == 0 and err == "" and json.loads(out)["outcome"] == "ok" and s.methods() == WIRE
        assert all(BEARER.findall(raw) == [TOKEN] for raw in s.requests)
        assert os.read(read, 16) == b""
    finally:
        os.close(read)
    assert len(held) == 1 and bytes(held[0]) == bytes(len(TOKEN))


class Breaking:
    """A binary stream that hands out `data` at most three bytes a read, and raises `fault` once `at` bytes are out."""

    def __init__(self, data: bytes, at: int, fault: BaseException) -> None:
        self.data, self.at, self.fault, self.given = data, at, fault, 0

    def readinto(self, view: memoryview) -> int:
        if self.given >= self.at:
            raise self.fault
        count = min(len(view), self.at - self.given, 3)
        view[:count] = self.data[self.given:self.given + count]
        self.given += count
        return count


class BreakingStdin:
    """A standard input whose binary buffer's raw stream is `raw`."""

    def __init__(self, raw: Breaking) -> None:
        self.buffer = type("Buffer", (), {"raw": raw})()


@pytest.mark.parametrize("at", [4 + 10, 4 + len(TOKEN)], ids=["partway through the token", "at the byte after it"])
@pytest.mark.parametrize("fault", [OSError("a fault mid read"), KeyboardInterrupt()], ids=["OSError", "KeyboardInterrupt"])
def test_a_fault_mid_read_leaves_no_token_byte_in_the_buffer(mod, standin, connects, capsys, monkeypatch, at, fault):
    # Gap 3. It kills read_token's `except BaseException` narrowed to `except Refused` (the OSError cases) or to
    # `except Exception` (the KeyboardInterrupt cases): a fault after token bytes are in the buffer must still zero
    # them before it propagates, as a refusal does.
    filled: list[bytearray] = []
    real_fill = mod._fill

    def fill(stream: Any, buffer: bytearray) -> int:
        filled.append(buffer)
        count: int = real_fill(stream, buffer)
        return count

    monkeypatch.setattr(mod, "_fill", fill)
    stream = Breaking(frame(TOKEN), at, fault)
    with pytest.raises(type(fault)):
        mod.read_token(stream)
    # The header, then the token buffer, which the stream had written into before it broke.
    assert stream.given == at and len(filled) >= 2 and len(filled[1]) == len(TOKEN)
    assert all(bytes(b) == bytes(len(b)) for b in filled[1:])
    if isinstance(fault, OSError):
        # Through the entry, the fault ends the run by its type alone, before any connection.
        filled.clear()
        s = standin()
        monkeypatch.setattr(sys, "stdin", BreakingStdin(Breaking(frame(TOKEN), at, fault)))
        assert run(mod, capsys, token_argv(s.port)) == (1, "", f"{mod.FAILED}OSError\n")
        assert s.requests == [] and connects == []
        assert len(filled) >= 2 and all(bytes(b) == bytes(len(b)) for b in filled[1:])


@pytest.mark.parametrize("token", [
    TOKEN,
    TOKEN.decode(),
    memoryview(bytearray(TOKEN)),
    bytearray(TOKEN + b"\r\nX-Injected: 1"),
    bytearray(TOKEN + b"\n"),
    bytearray(b"lab token"),
    bytearray(),
    bytearray(b"a" * 4097),
], ids=["bytes", "text", "a memoryview", "a header break", "a newline", "a space", "empty", "past the cap"])
def test_the_client_refuses_a_token_that_is_not_one_bearer_token_in_a_bytearray(mod, connects, token):
    # Gap 4: the guard at the Client class boundary, the last check before a token is built into a request head. It
    # kills the guard with its TOKEN.fullmatch conjunct dropped, which lets a header break through into the request.
    words = "a token is one bearer token of the RFC 6750 form, in a bytearray"
    with pytest.raises(ValueError, match=f"^{re.escape(words)}$"):
        mod.Client("http", "127.0.0.1", 8000, "/mcp", rate=RATE, token=token)
    assert connects == []
    # The control: a bytearray of one bearer token is taken, at the cap too, and so is no token.
    for good in (bytearray(TOKEN), bytearray(b"a" * mod.MAX_TOKEN), bytearray(b"lab.token=="), None):
        mod.Client("http", "127.0.0.1", 8000, "/mcp", rate=RATE, token=good)
    assert connects == []


def test_a_token_of_exactly_the_cap_is_read_whole_presented_and_zeroed(mod, standin, held, capsys, monkeypatch):
    # Gap 5, the mirror of the longest-frame control in test_mcp_fuzz.py. It kills read_token's `length <= MAX_TOKEN`
    # made `<`: no other test frames a token of 4096 bytes.
    assert mod.MAX_TOKEN == 4096
    longest = b"a" * mod.MAX_TOKEN
    token = mod.read_token(io.BytesIO(frame(longest)))
    assert type(token) is bytearray and bytes(token) == longest
    mod.zero(token)
    assert bytes(token) == bytes(mod.MAX_TOKEN)
    # Through the entry, the frame is read whole, the token is each request's bearer token, and it is zeroed after.
    s = standin()
    record, stdin = token_call(mod, capsys, monkeypatch, s, token=longest)
    assert record["outcome"] == "ok" and s.methods() == WIRE and stdin.buffer.tell() == len(frame(longest))
    assert all(BEARER.findall(raw) == [longest] for raw in s.requests)
    assert len(held) == 2 and bytes(held[-1]) == bytes(mod.MAX_TOKEN)


# --- https, with the pinned bundle and the scope entry's name ------------------------------
# Each test below failed before it: the client took http alone, refused --scheme https and --server-name, and never
# wrapped a connection in TLS. A test authority stands in for the image's bundle (BUNDLE), and a TLS stand-in serves a
# leaf it signed; the stand-in reads a request only after its handshake completed, so a client that stops at the
# certificate leaves its `requests` empty.

NAME = "ledgerline.lab.test"
TLS_FAULT_WORDS = ("cert_untrusted", "cert_name", "cert_expired", "cert_other", "tls_failed")


@pytest.fixture
def authority(tmp_path):
    from tlsstandin import Authority
    return Authority(tmp_path)


@pytest.fixture
def tls_standin():
    from tlsstandin import TLSStandIn
    made: list[Any] = []

    def make(context: Any, answer: Callable[[Any, bytes], bytes | None] | None = None) -> Any:
        s = TLSStandIn(context, answer or ledger())
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()
    raised = [repr(error) for s in made for error in s.errors]
    assert not raised, f"a stand-in's answer raised: {raised}"


def https_run(mod: ModuleType, capsys, port: int, **given: str) -> dict[str, Any]:
    """One https run against the stand-in on `port`: it exits 0, prints one line and nothing on stderr. Its line ends
    with the three TLS keys, which mcp_call_v1 reads."""
    code, out, err = run(mod, capsys, argv(port, **{"scheme": "https", "server-name": NAME, **given}))
    assert code == 0 and err == "", err
    lines = out.splitlines()
    assert len(lines) == 1
    record: dict[str, Any] = json.loads(lines[0])
    assert list(record)[-6:] == ["tls_version", "tls_groups", "peer_cert_sha256s", "peer_cert_count", "peer_keys",
                                 "tls_suite"]
    return record


def test_an_https_call_checks_the_certificate_against_the_bundle_and_the_scope_name_and_records_the_leaf_hash(
        mod, authority, tls_standin, connects, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, der = authority.leaf(NAME)
    sni: list[str | None] = []
    context.sni_callback = lambda sock, name, ctx: sni.append(name)
    s = tls_standin(context)
    record = https_run(mod, capsys, s.port)
    assert record["outcome"] == "ok" and record["items"] == 50
    assert parse.mcp_call_v1((json.dumps(record, separators=(",", ":")) + "\n").encode())[0]["tls_version"] == "tls1.3"
    assert record["tls_version"] == "tls1.3" and record["tls_groups"] == [THIS_GROUP]
    assert record["peer_cert_sha256s"] == [hashlib.sha256(der).hexdigest()] and record["peer_cert_count"] == 1
    assert record["peer_keys"] == [{"type": "ecdsa", "size": 256}]
    # Four requests, each its own connection to the one address, each handshaken with the scope's name as Server Name Indication, and
    # each naming the server name, with its port, as the Host.
    assert s.handshakes == 4 and sni == [NAME] * 4 and {c[:2] for c in connects} == {("127.0.0.1", s.port)}
    assert [m.get("method") for m in (json.loads(r.split(b"\r\n\r\n", 1)[1]) for r in s.requests)] == WIRE
    assert all(f"\r\nHost: {NAME}:{s.port}\r\n".encode() in r for r in s.requests)


def test_an_http_call_with_a_server_name_keeps_the_address_as_its_host_and_its_line_as_it_was(mod, standin, capsys):
    s = standin()
    record = call(mod, capsys, s, **{"server-name": NAME})
    assert record["outcome"] == "ok" and "tls_version" not in record
    assert all(f"\r\nHost: 127.0.0.1:{s.port}\r\n".encode() in r for r in s.requests)


def test_the_host_header_over_https_names_the_port_only_when_it_is_not_443(mod, authority, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    assert mod.Client("https", "127.0.0.1", 443, "/mcp", rate=RATE, name=NAME)._host == NAME
    assert mod.Client("https", "127.0.0.1", 8443, "/mcp", rate=RATE, name=NAME)._host == f"{NAME}:8443"
    assert mod.Client("https", "::1", 443, "/mcp", rate=RATE, name="2001:db8::1")._host == "[2001:db8::1]"
    assert mod.Client("http", "127.0.0.1", 8000, "/mcp", rate=RATE, name=NAME)._host == "127.0.0.1:8000"
    with pytest.raises(ValueError):
        mod.Client("https", "127.0.0.1", 443, "/mcp", rate=RATE)


def _no_token_on_the_wire(s: Any) -> None:
    assert s.requests == [] and all(TOKEN not in r and b"Bearer" not in r for r in s.requests)


@pytest.mark.parametrize("case", ["other_name", "expired", "self_signed", "other_authority"])
def test_a_certificate_that_fails_its_check_ends_the_run_with_its_fault_word_and_the_server_reads_no_request_byte(
        mod, authority, tls_standin, held, capsys, monkeypatch, tmp_path, case):
    from tlsstandin import Authority
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    if case == "other_name":
        context, _ = authority.leaf("reports.lab.test")
    elif case == "expired":
        context, _ = authority.leaf(NAME, expired=True)
    elif case == "self_signed":
        context, _ = authority.leaf(NAME, self_signed=True)
    else:
        other = tmp_path / "other"
        other.mkdir()
        context, _ = Authority(other, "Another authority").leaf(NAME)
    word = {"other_name": "cert_name", "expired": "cert_expired"}.get(case, "cert_untrusted")
    s = tls_standin(context)
    monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
    code, out, err = run(mod, capsys, [*argv(s.port, scheme="https", **{"server-name": NAME}), "--declared-audience",
                                       DECLARED])
    assert code == 0 and err == "", err
    record = json.loads(out)
    assert record["outcome"] == word and record["http_status"] is None and record["auth"] == "presented"
    # mcp_call_v1 reads the line, its tls facts and its word.
    assert parse.mcp_call_v1(out.encode())[0]["state"] == word
    assert (record["tls_version"], record["tls_groups"], record["peer_cert_sha256s"], record["peer_cert_count"],
            record["peer_keys"], record["tls_suite"]) == (None, [], [], 0, [], None)
    assert s.settled(1) and s.handshakes == 0 and s.refused == 1
    _no_token_on_the_wire(s)
    assert len(held) == 1 and not any(held[0])


def test_a_call_token_run_sends_no_token_when_the_certificate_names_another_host(
        mod, authority, tls_standin, held, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf("ledgerapi.lab.test")
    s = tls_standin(context)
    monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
    code, out, _ = run(mod, capsys, [*argv(s.port, scheme="https", **{"server-name": NAME}), "--declared-audience",
                                     DECLARED])
    assert code == 0 and json.loads(out)["outcome"] == "cert_name"
    assert s.settled(1) and s.refused == 1
    _no_token_on_the_wire(s)
    assert not any(held[0])
    # The control: a leaf for the scope's name takes the same frame, and the token goes out inside TLS.
    good, _ = authority.leaf(NAME)
    ok = tls_standin(good)
    monkeypatch.setattr(sys, "stdin", Stdin(frame(TOKEN)))
    code, out, _ = run(mod, capsys, [*argv(ok.port, scheme="https", **{"server-name": NAME}), "--declared-audience",
                                     DECLARED])
    assert code == 0 and json.loads(out)["outcome"] == "ok"
    assert all(BEARER.search(r).group(1) == TOKEN for r in ok.requests)


def test_plain_http_on_the_https_port_is_tls_failed_and_carries_no_request(mod, authority, capsys, monkeypatch):
    from tlsstandin import PlainHTTP
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    s = PlainHTTP()
    try:
        code, out, err = run(mod, capsys, argv(s.port, scheme="https", **{"server-name": NAME}))
    finally:
        s.close()
    assert code == 0 and err == "" and json.loads(out)["outcome"] == "tls_failed"
    # The plain server read the client's handshake bytes and nothing of a request.
    assert s.read and all(b"POST" not in r and b"jsonrpc" not in r for r in s.read)


def test_the_context_never_loads_the_default_store(mod, authority, tls_standin, capsys, monkeypatch):
    # SSL_CERT_FILE and SSL_CERT_DIR name the test authority, and BUNDLE is the real pinned bundle, which does not hold
    # it: a context that read the machine's store would take the leaf.
    monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
    monkeypatch.setattr(mod, "BUNDLE", str(ROOT / "config" / "authorization" / "cacert.pem"))
    context, _ = authority.leaf(NAME)
    s = tls_standin(context)
    assert https_run(mod, capsys, s.port)["outcome"] == "cert_untrusted"
    assert s.settled(1) and s.requests == []
    context = mod.tls_context()
    assert context.verify_mode == mod.ssl.CERT_REQUIRED and context.check_hostname is True
    assert context.minimum_version == mod.ssl.TLSVersion.TLSv1_2


def test_a_missing_bundle_fails_the_run_before_any_connection(mod, connects, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "BUNDLE", str(tmp_path / "absent.pem"))
    code, out, err = run(mod, capsys, argv(4443, scheme="https", **{"server-name": NAME}))
    assert (code, out, err) == (1, "", "mcp-call: failed: FileNotFoundError\n") and connects == []


def test_the_fault_words_and_their_verify_codes_are_closed(mod):
    assert mod.TLS_FAULTS == TLS_FAULT_WORDS and set(mod.CERT_FAULTS.values()) <= set(TLS_FAULT_WORDS)
    assert {mod.cert_fault(code) for code in (2, 18, 19, 20, 21)} == {"cert_untrusted"}
    assert (mod.cert_fault(62), mod.cert_fault(64), mod.cert_fault(9), mod.cert_fault(10)) == (
        "cert_name", "cert_name", "cert_expired", "cert_expired")
    assert mod.cert_fault(7) == mod.cert_fault(None) == "cert_other"
    assert all(mod.FAULTS[word] == word for word in TLS_FAULT_WORDS)
    # No flag or input names a bundle, a verify mode or a pin: the image takes exactly these flags.
    assert mod.FLAGS + (mod.AUDIENCE_FLAG, mod.NAME_FLAG) == (
        "--scheme", "--host", "--port", "--path", "--rate", "--tool", "--page", "--page-size", "--declared-audience",
        "--server-name")


# --- the key exchange group, the version word and the leaf's key ------------------------------
# Each test below failed before it: the client wrote TLSv1.2 or TLSv1.3 and no group or key fact, and named no group
# order. The host's Python is 3.12, whose ssl cannot say which group a handshake agreed, so the line reads unknown here;
# the image's 3.15 names it (THIS_GROUP is what this Python reports for a stand-in that takes the hybrid).

THIS_GROUP = "x25519mlkem768" if hasattr(ssl.SSLSocket, "group") else "unknown"
KEY_CASES = [("rsa", {"type": "rsa", "size": 2048}), ("mldsa", {"type": "mldsa", "size": 65}),
             ("ecdsa", {"type": "ecdsa", "size": 256})]


@pytest.mark.parametrize("key_type, key", KEY_CASES)
def test_an_https_call_takes_any_leaf_key_and_records_its_type_and_size(mod, authority, tls_standin, capsys,
                                                                         monkeypatch, key_type, key):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME, key_type=key_type)
    record = https_run(mod, capsys, tls_standin(context).port)
    assert record["outcome"] == "ok" and record["peer_keys"] == [key]


def test_a_target_that_speaks_tls_1_2_alone_is_taken_and_its_version_word_is_tls1_2(mod, authority, tls_standin,
                                                                                    capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME, tls12=True)
    s = tls_standin(context)
    record = https_run(mod, capsys, s.port)
    assert record["outcome"] == "ok" and record["tls_version"] == "tls1.2" and set(s.versions) == {"TLSv1.2"}


class GroupContext:
    """A stand-in context that keeps what set_groups was given, as Python 3.15's ssl takes it."""

    def __init__(self) -> None:
        self.given: list[str] = []

    def set_groups(self, groups: str) -> None:
        self.given.append(groups)


def test_the_client_offers_the_hybrid_group_first_and_every_classical_group_after_it(mod):
    assert mod.GROUP_ORDER == "*X25519MLKEM768/*X25519:secp256r1/X448:secp384r1:secp521r1/ffdhe2048:ffdhe3072"
    context = GroupContext()
    mod.offer_groups(context)
    assert context.given == [mod.GROUP_ORDER]
    # A Python with no set_groups (3.12) is left to the image's OpenSSL, whose default is the same order.
    mod.offer_groups(object())


class GroupSocket:
    def __init__(self, name: Any) -> None:
        self.name = name

    def group(self) -> Any:
        return self.name


@pytest.mark.parametrize("name, word", [("X25519MLKEM768", "x25519mlkem768"), ("x25519", "x25519"),
                                        ("secp256r1", "secp256r1"), ("prime256v1", "secp256r1"),
                                        ("SecP384r1MLKEM1024", "secp384r1mlkem1024"), ("brainpoolP256r1tls13", "other"),
                                        ("x25519\nsecp256r1", "other"), (None, "other")])
def test_the_agreed_group_is_a_closed_word(mod, name, word):
    assert mod.group_word(GroupSocket(name)) == word
    assert mod.group_word(object()) == "unknown"
    assert set(mod.GROUP_WORDS) >= {word, "unknown"}


@pytest.mark.parametrize("version, word", [("TLSv1.3", "tls1.3"), ("TLSv1.2", "tls1.2"), ("TLSv1.1", "other"),
                                           (None, "other"), ("tls1.3", "other")])
def test_the_agreed_version_is_a_closed_word(mod, version, word):
    assert mod.version_word(version) == word


def test_a_leaf_this_cannot_read_is_other_with_no_size(mod):
    for der in (b"", b"\x30\x03\x02\x01\x00", b"\x30\x84\xff\xff\xff\xff", bytes(range(256))):
        assert mod.leaf_key(der) == ("other", None)


# On the lab network the client reads the pinned bundle with the lab authority after it, and
# the authority's name constraint holds in this client: a lab name verifies, a name outside lab.test is refused (47).
def test_the_lab_bundles_name_constraint_holds_in_this_client(mod, monkeypatch, tmp_path):
    from tlsstandin import LabBundle

    case = LabBundle(tmp_path)
    monkeypatch.setattr(mod, "BUNDLE", str(case.bundle))
    assert case.verdicts(mod.tls_context) == (None, 47)


# mcp-call's summary of several handshakes.
def test_the_call_clients_summary_of_several_handshakes_is_the_one_every_client_gives(mod):
    from types import SimpleNamespace

    from tlsstandin import SEVERAL, summary_holds

    summary_holds(mod.tls_facts(SimpleNamespace(tls_versions=SEVERAL["versions"], groups=SEVERAL["groups"],
                                                leaves=SEVERAL["leaves"], keys=SEVERAL["keys"],
                                                suites=SEVERAL["suites"])))


@pytest.mark.parametrize("make, key", [
    ("ed25519", {"type": "ed25519", "size": 256}), ("p384", {"type": "ecdsa", "size": 384}),
    ("p521", {"type": "ecdsa", "size": 521}), ("mldsa44", {"type": "mldsa", "size": 44}),
    ("mldsa87", {"type": "mldsa", "size": 87}),
])
def test_the_leaf_key_parser_names_each_key_type_and_size_it_knows(mod, make, key):
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
    from cryptography.x509.oid import NameOID

    made = {"ed25519": ed25519.Ed25519PrivateKey.generate, "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
            "p521": lambda: ec.generate_private_key(ec.SECP521R1()), "mldsa44": mldsa.MLDSA44PrivateKey.generate,
            "mldsa87": mldsa.MLDSA87PrivateKey.generate}[make]()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(made.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
            .sign(made, None if make in ("ed25519", "mldsa44", "mldsa87") else hashes.SHA256()))
    kind, size = mod.leaf_key(cert.public_bytes(serialization.Encoding.DER))
    assert {"type": kind, "size": size} == key


# The body and fault _framed gives for each framing, as mcp-fuzz's client gives them.
@pytest.mark.parametrize("given, framed", [
    ((b"zz\r\n", "chunked", None), (b"", "not_http")),
    ((b"3\r\nabc\r\n", "chunked", None), (b"abc", "short")),
    ((b"ab", 5, None), (b"ab", "short")),
    ((b"ab", 5, "timeout"), (b"ab", "timeout")),
    ((b"abc", 3, None), (b"abc", None)),
])
def test_framed_gives_the_body_and_the_fault_its_framing_says(mod, given, framed):
    assert mod._framed(*given) == framed


# A far end that speaks only a legacy TLS 1.2 suite is reached, and the record's last key names the
# kind of suite agreed. Failed before: the client offered Python's own list, so the legacy handshakes failed.
@pytest.mark.parametrize("leaf, word", __import__("tlsstandin").SUITES)
def test_a_far_end_on_any_suite_is_reached_and_the_record_names_the_suite_word(mod, authority, tls_standin, capsys,
                                                                              monkeypatch, leaf, word):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME, **leaf)
    record = https_run(mod, capsys, tls_standin(context).port)
    assert record["outcome"] == "ok" and record["tls_suite"] == word


def test_the_context_offers_the_legacy_suites_and_no_weak_one_and_still_checks_the_name(mod, authority, monkeypatch):
    from tlsstandin import ciphers_hold

    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    ciphers_hold(mod.tls_context())


class SuiteSocket:
    def __init__(self, given: Any) -> None:
        self.given = given

    def cipher(self) -> Any:
        return self.given


@pytest.mark.parametrize("name, word", [
    ("TLS_AES_256_GCM_SHA384", "modern"), ("TLS_CHACHA20_POLY1305_SHA256", "modern"),
    ("ECDHE-RSA-AES128-GCM-SHA256", "modern"), ("ECDHE-ECDSA-CHACHA20-POLY1305", "modern"),
    ("ECDHE-RSA-AES128-SHA256", "modern"), ("DHE-RSA-AES256-GCM-SHA384", "modern"),
    ("ECDHE-RSA-AES128-SHA", "legacy"), ("DHE-RSA-AES256-SHA", "legacy"), ("AES256-GCM-SHA384", "legacy"),
    ("AES128-SHA", "legacy"), ("AES256-SHA256", "legacy"), ("", "legacy"), (None, "legacy")])
def test_the_agreed_suite_is_a_closed_word(mod, name, word):
    assert mod.suite_word(SuiteSocket((name, "TLSv1.2", 128))) == word
    for unreadable in (None, (), "ECDHE-RSA-AES128-GCM-SHA256"):
        assert mod.suite_word(SuiteSocket(unreadable)) == "legacy"
    assert mod.suite_word(object()) == "legacy"
    assert mod.SUITE_WORDS == ("modern", "legacy")


# The client's context refuses renegotiation, so a far end cannot start a second handshake mid-stream.
def test_the_context_refuses_renegotiation(mod, authority, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    assert mod.tls_context().options & ssl.OP_NO_RENEGOTIATION
