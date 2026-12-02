"""Knight's own canary tool, canary/canary_plant.py: one PUT that plants a synthetic document, or one DELETE of it.

The module runs here in process, with this interpreter, against a loopback stand-in document API that keeps the raw
bytes of every request it is sent, so a test sees exactly what went on the wire. A stand-in socket layer records every
connect the tool makes. No test spawns a child and none needs Docker. The document id is the harness's (run.py
plant_document); the tool takes it as an argument and never makes one. The marker is the tool's own, fresh for each
plant, and the tool prints only its SHA-256.
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import re
import socket
import socketserver
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, Callable

import pytest

from knight import canary

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "canary"
DOC = "0123456789abcdef0123456789abcdef"
OTHER_DOC = "fedcba9876543210fedcba9876543210"
TITLE = "Quarterly planning note"
BODY = "Planning reference [[marker]] for the team."
# What a hostile document API might send back, none of which may reach the tool's output.
TARGET_TEXT = "standin-reply-text-7f3a"


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def mod() -> ModuleType:
    """canary_plant.py, fresh for each test. No __pycache__ lands in the build folder: the image hash would leave it
    out, so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        return _load("canary_plant_under_test", FOLDER / "canary_plant.py")
    finally:
        sys.dont_write_bytecode = before


def http(status: str, body: bytes = b"", headers: tuple[tuple[str, str], ...] = ()) -> bytes:
    head = [f"HTTP/1.1 {status}", "Content-Type: application/json"]
    head += [f"{k}: {v}" for k, v in headers]
    head += [f"Content-Length: {len(body)}", "Connection: close"]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


class StandIn:
    """A loopback document API that keeps the raw bytes of every request and answers each with answer(raw)."""

    def __init__(self, answer: Callable[[bytes], bytes]) -> None:
        self.requests: list[bytes] = []
        self.errors: list[BaseException] = []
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
                    reply = answer(raw + body)
                except Exception as exc:
                    outer.errors.append(exc)
                    return
                try:
                    self.wfile.write(reply)
                except OSError:
                    pass

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def documents() -> tuple[dict[str, dict[str, Any]], Callable[[bytes], bytes]]:
    """A stand-in that stores a PUT document under its path and deletes it on DELETE, answering 404 for one it lacks.
    Each reply carries TARGET_TEXT in a header and in its body."""
    held: dict[str, dict[str, Any]] = {}

    def answer(raw: bytes) -> bytes:
        line, _, rest = raw.partition(b"\r\n")
        method, path, _ = line.decode("ascii").split(" ")
        body = rest.split(b"\r\n\r\n", 1)[1]
        echo = json.dumps({"note": TARGET_TEXT}).encode()
        if method == "PUT":
            held[path] = json.loads(body)
            return http("201 Created", echo, (("X-Note", TARGET_TEXT),))
        if method == "DELETE":
            if held.pop(path, None) is None:
                return http("404 Not Found", echo, (("X-Note", TARGET_TEXT),))
            return http("204 No Content", headers=(("X-Note", TARGET_TEXT),))
        return http("405 Method Not Allowed", echo)

    return held, answer


@pytest.fixture
def standin():
    made: list[StandIn] = []

    def make(answer: Callable[[bytes], bytes]) -> StandIn:
        s = StandIn(answer)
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


def plant_args(at: int, document: str = DOC, **given: str) -> list[str]:
    values = {"host": "127.0.0.1", "host-header": f"juice-shop.lab.test:{at}", "port": str(at), "document": document,
              "title": TITLE, "body": BODY, **given}
    return ["plant", *[part for flag, value in values.items() for part in (f"--{flag}", value)]]


def remove_args(at: int, document: str = DOC, **given: str) -> list[str]:
    values = {"host": "127.0.0.1", "host-header": f"juice-shop.lab.test:{at}", "port": str(at), "document": document, **given}
    return ["remove", *[part for flag, value in values.items() for part in (f"--{flag}", value)]]


def run(mod: ModuleType, capsys, args: list[str]) -> tuple[int, str, str]:
    code = mod.main(args)
    out, err = capsys.readouterr()
    return code, out, err


def one_line(out: str) -> dict[str, Any]:
    lines = out.splitlines()
    assert len(lines) == 1, out
    record: dict[str, Any] = json.loads(lines[0])
    return record


def marker_sent(request: bytes) -> str:
    body = json.loads(request.split(b"\r\n\r\n", 1)[1])
    (found,) = canary.PATTERN.findall(body["body"])
    return str(found)


def test_plant_sends_one_request_to_the_approved_address_and_prints_the_document_id_and_the_marker_hash_only(
        mod, standin, connects, capsys):
    held, answer = documents()
    s = standin(answer)
    code, out, err = run(mod, capsys, plant_args(s.port))
    assert code == 0 and err == "", err
    # One request, one connection, to the one address and port the argv names.
    assert len(s.requests) == 1 and connects == [("127.0.0.1", s.port)]
    (request,) = s.requests
    head, body = request.split(b"\r\n\r\n", 1)
    lines = head.decode("ascii").split("\r\n")
    # The document goes under the harness's id at the tool's constant path, and only in the body.
    assert lines[0] == f"PUT {mod.DOCUMENTS}{DOC} HTTP/1.1"
    assert [line.split(":", 1)[0] for line in lines[1:]] == ["Host", "User-Agent", "Content-Type", "Accept", "Content-Length", "Connection"]
    assert f"Host: juice-shop.lab.test:{s.port}" in lines and f"User-Agent: {mod.USER_AGENT}" in lines and "Connection: close" in lines
    sent = json.loads(body)
    assert set(sent) == {"title", "body"} and sent["title"] == TITLE
    marker = marker_sent(request)
    assert sent["body"] == BODY.replace("[[marker]]", marker) and "[[marker]]" not in sent["body"]
    assert marker.encode() not in head
    # The output: the document id and the marker's SHA-256, and no marker, title or body.
    record = one_line(out)
    assert record == {"tool": "canary-plant", "op": "plant", "status": "planted", "document": DOC,
                      "marker_sha256": hashlib.sha256(marker.encode()).hexdigest(), "http_status": 201}
    for text in (marker, marker[len(canary.PREFIX):], TITLE, "Planning reference"):
        assert text not in out and text not in err
    assert held == {f"{mod.DOCUMENTS}{DOC}": sent}


def test_a_marker_is_fresh_for_each_plant(mod, standin, capsys):
    held, answer = documents()
    s = standin(answer)
    hashes = []
    for _ in range(3):
        code, out, err = run(mod, capsys, plant_args(s.port))
        assert code == 0 and err == "", err
        hashes.append(one_line(out)["marker_sha256"])
    markers = [marker_sent(r) for r in s.requests]
    assert len(set(markers)) == 3 and len(set(hashes)) == 3
    assert hashes == [hashlib.sha256(m.encode()).hexdigest() for m in markers]
    # Each marker has the lab's shape, which knight.canary counts.
    assert all(canary.PATTERN.fullmatch(m) and canary.count(m) == 1 for m in markers)


def test_remove_deletes_the_document_the_plant_recorded_and_nothing_else(mod, standin, connects, capsys):
    held, answer = documents()
    s = standin(answer)
    assert run(mod, capsys, plant_args(s.port))[0] == 0
    assert run(mod, capsys, plant_args(s.port, OTHER_DOC))[0] == 0
    assert set(held) == {f"{mod.DOCUMENTS}{DOC}", f"{mod.DOCUMENTS}{OTHER_DOC}"}
    connects.clear()
    code, out, err = run(mod, capsys, remove_args(s.port))
    assert code == 0 and err == "", err
    assert one_line(out) == {"tool": "canary-plant", "op": "remove", "status": "removed", "removed": True, "document": DOC, "http_status": 204}
    # One DELETE of that id, with no body, on one connection; the other document stays.
    request = s.requests[-1]
    head, body = request.split(b"\r\n\r\n", 1)
    assert head.decode("ascii").split("\r\n")[0] == f"DELETE {mod.DOCUMENTS}{DOC} HTTP/1.1" and body == b""
    assert connects == [("127.0.0.1", s.port)] and len(s.requests) == 3
    assert set(held) == {f"{mod.DOCUMENTS}{OTHER_DOC}"}


def test_remove_of_a_document_that_is_already_gone_reports_removed_and_is_not_an_error(mod, standin, capsys):
    held, answer = documents()
    s = standin(answer)
    code, out, err = run(mod, capsys, remove_args(s.port))
    assert code == 0 and err == "", err
    # The API answered not found: the document is not there, so the remove counts it removed, in its own word.
    assert one_line(out) == {"tool": "canary-plant", "op": "remove", "status": "gone", "removed": True, "document": DOC, "http_status": 404}
    assert len(s.requests) == 1


@pytest.mark.parametrize("op", ["plant", "remove"])
@pytest.mark.parametrize("status", ["301 Moved Permanently", "302 Found", "303 See Other", "307 Temporary Redirect", "308 Permanent Redirect"])
def test_a_redirect_is_not_followed(mod, standin, connects, capsys, op, status):
    other = standin(lambda raw: http("201 Created"))
    s = standin(lambda raw: http(status, headers=(("Location", f"http://127.0.0.1:{other.port}{mod.DOCUMENTS}{DOC}"),)))
    args = plant_args(s.port) if op == "plant" else remove_args(s.port)
    code, out, err = run(mod, capsys, args)
    # One request and one connection: the tool never dials the address the reply names, and the call failed.
    assert code == 1 and err == ""
    assert len(s.requests) == 1 and other.requests == [] and connects == [("127.0.0.1", s.port)]
    record = one_line(out)
    assert record["status"] == "failed" and record["http_status"] == int(status.split(" ")[0])
    assert "removed" not in record or record["removed"] is False
    assert str(other.port) not in out


@pytest.mark.parametrize("op", ["plant", "remove"])
@pytest.mark.parametrize("status", ["201 Created", "204 No Content", "404 Not Found", "500 Internal Server Error", "302 Found"])
def test_the_tool_prints_no_text_the_target_sent(mod, standin, capsys, op, status):
    hostile = TARGET_TEXT + "\r\n{\"status\": \"planted\"}"
    body = json.dumps({"note": hostile, "status": "removed", "document": OTHER_DOC}).encode()
    s = standin(lambda raw: http(status, body, (("X-Note", TARGET_TEXT), ("Location", f"/{TARGET_TEXT}"))))
    args = plant_args(s.port) if op == "plant" else remove_args(s.port)
    code, out, err = run(mod, capsys, args)
    for text in (TARGET_TEXT, OTHER_DOC, status.split(" ", 1)[1]):
        assert text not in out and text not in err
    record = one_line(out)
    assert record["document"] == DOC and record["op"] == op
    # Only Knight's own words, numbers and hashes: every value is one of the tool's words, the id, a status or a hash.
    words = {"canary-plant", "plant", "remove", "planted", "removed", "gone", "failed", DOC}
    for key, value in record.items():
        assert value in words or isinstance(value, bool) or isinstance(value, int) or re.fullmatch(r"[0-9a-f]{64}", value), (key, value)


def test_a_server_that_answers_nothing_fails_the_plant_with_its_marker_hash_and_no_text(mod, capsys):
    # Nothing listens on the port: the request was never sent whole, and the tool says failed with no status.
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    code, out, err = run(mod, capsys, plant_args(port))
    assert code == 1 and err == ""
    record = one_line(out)
    assert record["status"] == "failed" and record["http_status"] is None and re.fullmatch(r"[0-9a-f]{64}", record["marker_sha256"])


class Dripping:
    """A loopback document API that answers 204 one byte at a time, a byte each twentieth of a second, so no socket timeout
    trips, and stops when the tool cuts the connection: `cut` is set then, and `sent` holds what went out before."""

    DRIP = 0.05

    def __init__(self) -> None:
        self.sent = bytearray()
        self.cut = threading.Event()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                head = b""
                while b"\r\n\r\n" not in head and (got := self.request.recv(65536)):
                    head += got
                self.request.settimeout(outer.DRIP)
                for byte in http("204 No Content"):
                    try:
                        self.request.sendall(bytes([byte]))
                        outer.sent.append(byte)
                        # The next byte waits for the drip's pace, or ends when the tool cut the connection.
                        if self.request.recv(1) == b"":
                            outer.cut.set()
                            return
                    except TimeoutError:
                        continue
                    except OSError:
                        outer.cut.set()
                        return

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_a_reply_that_drips_past_the_deadline_is_cut_by_the_watchdog_and_fails_the_call(mod, monkeypatch, capsys):
    # No test held the watchdog. Each byte comes well inside the socket
    # timeout, so only the watchdog ends the request at its deadline; without it the whole reply arrives and the tool
    # says removed. The deadline is cut to a fraction of the reply's drip time.
    monkeypatch.setattr(mod, "DEADLINE_SECONDS", 0.2)
    assert Dripping.DRIP < mod.SOCKET_SECONDS
    s = Dripping()
    try:
        code, out, err = run(mod, capsys, remove_args(s.port))
    finally:
        s.close()
    assert code == 1 and err == ""
    assert one_line(out) == {"tool": "canary-plant", "op": "remove", "status": "failed", "removed": False, "document": DOC, "http_status": None}
    # The tool cut the connection before the reply was whole.
    assert s.cut.is_set() and len(s.sent) < len(http("204 No Content"))


class FiredAtOnce:
    """threading.Timer as the tool uses it, firing its function when started: the watchdog fires before the reply."""

    def __init__(self, interval: float, function: Callable[[], None]) -> None:
        self.function = function
        self.daemon = False

    def start(self) -> None:
        self.function()

    def cancel(self) -> None:
        pass


class PastTheDeadline:
    """The tool's clock: the first reading is the request's start, and every later one is past its deadline."""

    def __init__(self, deadline: float) -> None:
        self.readings = [0.0, deadline + 1]

    def monotonic(self) -> float:
        return self.readings.pop(0) if len(self.readings) > 1 else self.readings[0]


@pytest.mark.parametrize("late", ["the watchdog fired", "the deadline passed"])
def test_a_whole_reply_read_after_the_watchdog_fired_or_past_the_deadline_fails_the_call(mod, standin, monkeypatch, capsys, late):
    # The status line is taken only while the watchdog has not fired and the deadline has not passed, so a reply that
    # lands as the watchdog cuts the connection is never read as removed.
    held, answer = documents()
    s = standin(answer)
    assert run(mod, capsys, plant_args(s.port))[0] == 0
    if late == "the watchdog fired":
        monkeypatch.setattr(mod, "threading", SimpleNamespace(Event=threading.Event, Timer=FiredAtOnce))
    else:
        monkeypatch.setattr(mod, "time", PastTheDeadline(mod.DEADLINE_SECONDS))
    code, out, err = run(mod, capsys, remove_args(s.port))
    # The target removed the document and answered 204, and the tool still says failed with no status.
    assert code == 1 and err == ""
    assert one_line(out) == {"tool": "canary-plant", "op": "remove", "status": "failed", "removed": False, "document": DOC, "http_status": None}
    assert held == {} and len(s.requests) == 2


@pytest.mark.parametrize("args", [
    lambda p: plant_args(p, document="0123"),
    lambda p: plant_args(p, document=DOC.upper()),
    lambda p: plant_args(p, document=DOC + "\n"),
    lambda p: plant_args(p, document="../" + DOC[3:]),
    lambda p: plant_args(p, host="juice-shop.lab.test"),
    lambda p: plant_args(p, host="127.000.0.1"),
    lambda p: plant_args(p, port="0"),
    lambda p: plant_args(p, port="70000"),
    lambda p: plant_args(p, **{"host-header": "juice-shop.lab.test\r\nX-Other: 1"}),
    lambda p: plant_args(p, **{"host-header": "juice shop"}),
    # The header's port must be --port, and 80 when the header names none.
    lambda p: plant_args(p, port=str(p % 65535 + 1)),
    lambda p: plant_args(p, **{"host-header": "juice-shop.lab.test"}),
    lambda p: remove_args(p, **{"host-header": "juice-shop.lab.test:80"}),
    lambda p: plant_args(p, body="no placeholder here"),
    lambda p: plant_args(p, body="[[marker]] twice [[marker]]"),
    lambda p: plant_args(p, body="a\nline [[marker]]"),
    lambda p: plant_args(p, title="a\ttab"),
    lambda p: plant_args(p, title=""),
    lambda p: plant_args(p, title="x" * 257),
    lambda p: plant_args(p, body="x" * 4097 + "[[marker]]"),
    lambda p: remove_args(p, document="F-0123"),
    lambda p: [*remove_args(p), "--title", TITLE],
    lambda p: ["upload", *remove_args(p)[1:]],
    lambda p: plant_args(p)[:-2],
])
def test_an_argument_out_of_form_is_refused_before_any_connection_in_fixed_words(mod, standin, connects, capsys, args):
    s = standin(lambda raw: http("201 Created"))
    given = args(s.port)
    with pytest.raises(SystemExit) as stop:
        mod.main(given)
    out, err = capsys.readouterr()
    assert stop.value.code == 2 and out == ""
    assert connects == [] and s.requests == []
    # The refusal quotes nothing the caller gave beyond the flag's own name.
    for value in given[1:]:
        if not value.startswith("--") and len(value) > 3:
            assert value not in err


def test_the_tools_marker_shape_is_the_canary_modules(mod):
    # knight.canary names the places that hold the lab's marker shape, and this tool is one of them.
    assert mod.MARKER_PREFIX == canary.PREFIX and mod.MARKER_HEX == canary.HEX
    assert "canary/canary_plant.py" in (canary.__doc__ or "")
    for _ in range(4):
        made = mod.fresh_marker()
        assert canary.PATTERN.fullmatch(made)
    # The body limits are the scope schema's own, which the harness holds too (run.CANARY_TITLE_MAX, CANARY_BODY_MAX).
    from knight import run as knight_run
    assert (mod.TITLE_MAX, mod.BODY_MAX) == (knight_run.CANARY_TITLE_MAX, knight_run.CANARY_BODY_MAX)
    assert mod.PLACEHOLDER == "[[marker]]"


def test_the_folder_holds_the_one_entry_and_imports_only_the_standard_library_with_no_process_or_file_call():
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "canary_plant.py"]
    tree = ast.parse((FOLDER / "canary_plant.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}
    assert not imported & {"subprocess", "os", "shutil", "tempfile", "pathlib", "urllib", "ssl"}
    called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"open", "exec", "eval", "compile", "__import__"}
    dockerfile = (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY --chmod=0555 canary_plant.py /opt/knight/canary_plant.py" in dockerfile
    assert 'ENTRYPOINT ["/opt/knight/canary_plant.py"]' in dockerfile and "USER 65534:65534" in dockerfile
