"""Knight's own canary tool, containers/canary/canary_plant.py: one PUT that plants a synthetic document, or one DELETE of it.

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
import ssl
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, Callable

import pytest

from knight import canary

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/canary"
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
              "title": TITLE, "body": BODY, "scheme": "http", **given}
    return ["plant", *[part for flag, value in values.items() for part in (f"--{flag}", value)]]


def remove_args(at: int, document: str = DOC, **given: str) -> list[str]:
    values = {"host": "127.0.0.1", "host-header": f"juice-shop.lab.test:{at}", "port": str(at), "document": document, "scheme": "http",
              **given}
    return ["remove", *[part for flag, value in values.items() for part in (f"--{flag}", value)]]


def run(mod: ModuleType, capsys, args: list[str]) -> tuple[int, str, str]:
    code = mod.main(args)
    out, err = capsys.readouterr()
    return code, out, err


def says_port(text: str, port: int) -> bool:
    """Whether `text` names `port` as a number of its own. A hash, a nonce or a document id holds five digits in a row often
    enough, so digits with a hexadecimal character on either side are no port."""
    return re.search(rf"(?<![0-9a-f]){port}(?![0-9a-f])", text) is not None


# The tests of a redirect hold that the other server's port is not in what the tool printed, and looked for
# its digits anywhere. The line holds a hash and a document id, so an ordinary port stood in one by chance: 44725 did, in
# a unit run of 2026-12-07.
@pytest.mark.parametrize(("text", "port", "said"), [
    ('{"document": "' + DOC + '", "http_status": 308}', 45678, False),
    ('{"marker_sha256": "7b0a3b68a1447253c986f4ec"}', 44725, False),
    ('{"nonce": "44725c98"}', 44725, False),
    ('{"nonce": "c9844725"}', 44725, False),
    ("http://127.0.0.1:44725/documents", 44725, True),
    ('{"port": 44725}', 44725, True),
    ("44725", 44725, True),
])
def test_a_port_is_a_number_of_its_own_and_never_digits_inside_a_hash(text, port, said):
    assert says_port(text, port) is said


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
    assert not says_port(out, other.port)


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
    assert "containers/canary/canary_plant.py" in (canary.__doc__ or "")
    for _ in range(4):
        made = mod.fresh_marker()
        assert canary.PATTERN.fullmatch(made)
    # The body limits are the scope schema's own, which the harness holds too (run.CANARY_TITLE_MAX, CANARY_BODY_MAX).
    from knight import run as knight_run
    assert (mod.TITLE_MAX, mod.BODY_MAX) == (knight_run.CANARY_TITLE_MAX, knight_run.CANARY_BODY_MAX)
    assert mod.PLACEHOLDER == "[[marker]]"


def test_the_folder_holds_the_one_entry_and_imports_only_the_standard_library_with_no_process_or_file_call():
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "cacert.pem", "canary_plant.py"]
    tree = ast.parse((FOLDER / "canary_plant.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}
    # ssl is imported for https alone, and its context is checked by test_the_context_never_loads_the_default_store and
    # by scripts/check_repo.py check_tool_trust.
    assert not imported & {"subprocess", "os", "shutil", "tempfile", "pathlib", "urllib"}
    called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"open", "exec", "eval", "compile", "__import__"}
    dockerfile = (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY --chmod=0555 canary_plant.py /opt/knight/canary_plant.py" in dockerfile
    assert 'ENTRYPOINT ["/opt/knight/canary_plant.py"]' in dockerfile and "USER 65534:65534" in dockerfile


# --- https, with the pinned bundle and the name the Host header gives --------------------
# Each test below failed before it: the tool took no --scheme and spoke plain HTTP alone. A test authority stands in
# for the image's bundle (BUNDLE), and a TLS stand-in serves a leaf it signed; the stand-in reads a request only after
# its handshake completed, so a tool that stops at the certificate leaves its `requests` empty.

NAME = "juice-shop.lab.test"


@pytest.fixture
def authority(tmp_path):
    from tlsstandin import Authority
    return Authority(tmp_path)


@pytest.fixture
def tls_standin():
    from tlsstandin import TLSStandIn
    made: list[Any] = []

    def make(context: Any, answer: Callable[[bytes], bytes]) -> Any:
        s = TLSStandIn(context, lambda message, raw: answer(raw))
        made.append(s)
        return s

    yield make
    for s in made:
        s.close()
    raised = [repr(error) for s in made for error in s.errors]
    assert not raised, f"a stand-in's answer raised: {raised}"


def test_an_https_plant_checks_the_certificate_against_the_bundle_and_the_host_name_and_records_the_leaf_hash(
        mod, authority, tls_standin, connects, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, der = authority.leaf(NAME)
    sni: list[Any] = []
    context.sni_callback = lambda sock, name, ctx: sni.append(name)
    held, answer = documents()
    s = tls_standin(context, answer)
    code, out, err = run(mod, capsys, plant_args(s.port, scheme="https"))
    assert code == 0 and err == "", err
    record = one_line(out)
    assert record["status"] == "planted" and record["http_status"] == 201
    assert record["tls_version"] == "tls1.3" and record["tls_fault"] is None and record["tls_group"] == THIS_GROUP
    assert record["peer_cert_sha256"] == hashlib.sha256(der).hexdigest()
    assert (record["peer_key_type"], record["peer_key_size"]) == ("ecdsa", 256)
    assert list(record)[-7:] == ["tls_version", "tls_group", "peer_cert_sha256", "peer_key_type", "peer_key_size",
                                 "tls_fault", "tls_suite"]
    assert sni == [NAME] and {c[:2] for c in connects} == {("127.0.0.1", s.port)} and len(s.requests) == 1
    assert f"\r\nHost: {NAME}:{s.port}\r\n".encode() in s.requests[0] and f"/v1/documents/{DOC}" in held


def test_an_http_plant_prints_the_line_it_always_printed(mod, standin, capsys):
    held, answer = documents()
    s = standin(answer)
    code, out, _ = run(mod, capsys, plant_args(s.port))
    assert code == 0 and "tls_version" not in one_line(out)
    code, out, _ = run(mod, capsys, plant_args(s.port, scheme="http"))
    assert code == 0 and "tls_version" not in one_line(out)


@pytest.mark.parametrize("case,word", [("other_name", "cert_name"), ("expired", "cert_expired"),
                                       ("self_signed", "cert_untrusted"), ("other_authority", "cert_untrusted")])
def test_a_certificate_that_fails_its_check_fails_the_call_with_its_word_and_the_target_reads_no_request_byte(
        mod, authority, tls_standin, capsys, monkeypatch, tmp_path, case, word):
    from tlsstandin import Authority
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    if case == "other_name":
        context, _ = authority.leaf("assistant.lab.test")
    elif case == "expired":
        context, _ = authority.leaf(NAME, expired=True)
    elif case == "self_signed":
        context, _ = authority.leaf(NAME, self_signed=True)
    else:
        other = tmp_path / "other"
        other.mkdir()
        context, _ = Authority(other, "Another authority").leaf(NAME)
    _, answer = documents()
    s = tls_standin(context, answer)
    for args in (plant_args(s.port, scheme="https"), remove_args(s.port, scheme="https")):
        code, out, err = run(mod, capsys, args)
        record = one_line(out)
        assert code == 1 and err == "" and record["status"] == "failed" and record["http_status"] is None
        assert (record["tls_version"], record["tls_group"], record["peer_cert_sha256"], record["peer_key_type"],
                record["peer_key_size"], record["tls_fault"], record["tls_suite"]) == (
            None, None, None, None, None, word, None)
    assert s.settled(2) and s.refused == 2 and s.requests == []


def test_plain_http_on_the_https_port_is_tls_failed_and_carries_no_request(mod, authority, capsys, monkeypatch):
    from tlsstandin import PlainHTTP
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    s = PlainHTTP()
    try:
        code, out, _ = run(mod, capsys, plant_args(s.port, scheme="https"))
    finally:
        s.close()
    assert code == 1 and one_line(out)["tls_fault"] == "tls_failed"
    assert s.read and all(b"PUT" not in r and b"marker" not in r for r in s.read)


def test_the_context_never_loads_the_default_store(mod, authority, tls_standin, capsys, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
    monkeypatch.setattr(mod, "BUNDLE", str(ROOT / "config" / "authorization" / "cacert.pem"))
    context, _ = authority.leaf(NAME)
    s = tls_standin(context, lambda raw: http("201 Created"))
    code, out, _ = run(mod, capsys, plant_args(s.port, scheme="https"))
    assert code == 1 and one_line(out)["tls_fault"] == "cert_untrusted"
    assert s.settled(1) and s.requests == []
    made = mod.tls_context()
    assert made.verify_mode == mod.ssl.CERT_REQUIRED and made.check_hostname is True
    assert made.minimum_version == mod.ssl.TLSVersion.TLSv1_2


@pytest.mark.parametrize("header,port", [(NAME, "443"), (f"{NAME}:8443", "8443")])
def test_an_https_host_header_names_its_port_only_when_it_is_not_443(mod, header, port):
    op, given = mod.arguments(["remove", "--host", "127.0.0.1", "--host-header", header, "--port", port, "--document",
                               DOC, "--scheme", "https"])
    assert (op, given["scheme"], given["port"]) == ("remove", "https", port)
    with pytest.raises(SystemExit):
        mod.arguments(["remove", "--host", "127.0.0.1", "--host-header", NAME, "--port", "80", "--document", DOC,
                       "--scheme", "https"])
    for bad in (["--scheme", "HTTPS"], ["--scheme", "ftp"], ["--scheme", "https", "--scheme", "https"]):
        with pytest.raises(SystemExit):
            mod.arguments(["remove", "--host", "127.0.0.1", "--host-header", header, "--port", port, "--document", DOC,
                           *bad])


def test_the_tls_tables_are_mcp_calls(mod):
    spec = importlib.util.spec_from_file_location("mcp_call_tables", ROOT / "containers/mcp-call" / "mcp_call.py")
    assert spec is not None and spec.loader is not None
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        other = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(other)
    finally:
        sys.dont_write_bytecode = before
    assert (mod.CERT_FAULTS, mod.TLS_FAULTS, mod.TLS_VERSIONS, mod.BUNDLE) == (
        other.CERT_FAULTS, other.TLS_FAULTS, other.TLS_VERSIONS, other.BUNDLE)


# --- the key exchange group, the version word and the leaf's key ------------------------------
# Each test below failed before it: the tool wrote TLSv1.2 or TLSv1.3 and no group or key fact, and named no group
# order. The host's Python is 3.12, whose ssl cannot say which group a handshake agreed; the image's 3.15 names it.

THIS_GROUP = "x25519mlkem768" if hasattr(ssl.SSLSocket, "group") else "unknown"


@pytest.mark.parametrize("key_type, key", [("rsa", ("rsa", 2048)), ("mldsa", ("mldsa", 65))])
def test_an_https_plant_takes_any_leaf_key_and_records_its_type_and_size(mod, authority, tls_standin, capsys,
                                                                          monkeypatch, key_type, key):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME, key_type=key_type)
    _, answer = documents()
    code, out, _ = run(mod, capsys, plant_args(tls_standin(context, answer).port, scheme="https"))
    record = one_line(out)
    assert code == 0 and record["status"] == "planted" and (record["peer_key_type"], record["peer_key_size"]) == key


def test_a_target_that_speaks_tls_1_2_alone_is_taken_and_its_version_word_is_tls1_2(mod, authority, tls_standin,
                                                                                    capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME, tls12=True)
    _, answer = documents()
    code, out, _ = run(mod, capsys, plant_args(tls_standin(context, answer).port, scheme="https"))
    assert code == 0 and one_line(out)["tls_version"] == "tls1.2"


def block_of(path: Path) -> str:
    """The TLS facts block of one client's source, from its opening marker to its closing one."""
    text = path.read_text(encoding="utf-8")
    start = text.index("# --- The TLS facts every https client of Knight's records")
    return text[start:text.index("# --- end of the TLS facts block", start)]


def test_the_tls_facts_block_is_mcp_calls_byte_for_byte(mod):
    assert block_of(FOLDER / "canary_plant.py") == block_of(ROOT / "containers/mcp-call" / "mcp_call.py")
    context = type("Context", (), {"given": [], "set_groups": lambda self, groups: self.given.append(groups)})()
    mod.offer_groups(context)
    assert context.given == [mod.GROUP_ORDER]


# On the lab network the client reads the pinned bundle with the lab authority after it, and
# the authority's name constraint holds in this client: a lab name verifies, a name outside lab.test is refused (47).
def test_the_lab_bundles_name_constraint_holds_in_this_client(mod, monkeypatch, tmp_path):
    from tlsstandin import LabBundle

    case = LabBundle(tmp_path)
    monkeypatch.setattr(mod, "BUNDLE", str(case.bundle))
    assert case.verdicts(mod.tls_context) == (None, 47)


# --scheme is required, as mcp-call, mcp-fuzz and agent-scan require it; the harness passes
# "{ai.scheme}" in every mode of every ai profile (tests/test_run.py holds it). With a default an https entry on a port
# not its scheme's own was planted in clear. Failed before: a run with no --scheme spoke http.
@pytest.mark.parametrize("op", ["plant", "remove"])
def test_a_run_that_names_no_scheme_is_refused(mod, capsys, op):
    given = [w for w in (plant_args(8443) if op == "plant" else remove_args(8443)) if True]
    if "--scheme" in given:
        at = given.index("--scheme")
        del given[at:at + 2]
    with pytest.raises(SystemExit):
        mod.arguments(given)
    assert capsys.readouterr().err.strip() == f"canary_plant.py: {op} needs --scheme"


class Relay:
    """A TCP relay on loopback to `port` for one connection, keeping every byte the client sent in `sent`, as the wire
    carried it."""

    def __init__(self, port: int) -> None:
        self.sent = bytearray()
        self._listen = socket.create_server(("127.0.0.1", 0))
        self.port = self._listen.getsockname()[1]
        self._done = threading.Event()
        threading.Thread(target=self._serve, args=(port,), daemon=True).start()

    def _serve(self, port: int) -> None:
        try:
            near, _ = self._listen.accept()
            far = socket.create_connection(("127.0.0.1", port))
        except OSError:
            self._done.set()
            return

        def back() -> None:
            try:
                while got := far.recv(65536):
                    near.sendall(got)
            except OSError:
                pass

        threading.Thread(target=back, daemon=True).start()
        try:
            while got := near.recv(65536):
                self.sent += got
                far.sendall(got)
        except OSError:
            pass
        finally:
            far.close()
            near.close()
            self._done.set()

    def close(self) -> bool:
        """Whether the client's side ended within five seconds; the listener closes either way."""
        ended = self._done.wait(5)
        self._listen.close()
        return ended


# ssl.SSLSocket.shutdown drops the socket's TLS object before it shuts the socket down, so a send that
# lands in that window goes out with no TLS around it. The watchdog now shuts down the plain socket under the TLS one
# and leaves the TLS object in place. Here a send is forced into exactly that window, while the tool's own thread waits
# after its handshake, and the relay shows whether any of its bytes crossed the wire in clear.
def test_the_watchdog_lets_no_byte_out_in_clear(mod, authority, tls_standin, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    # Long enough for the handshake to end first, so the watchdog meets a TLS socket.
    monkeypatch.setattr(mod, "DEADLINE_SECONDS", 1.0)
    context, _ = authority.leaf(NAME)
    s = tls_standin(context, lambda raw: None)
    relay = Relay(s.port)
    clear = b"knight-clear-probe-5c1e9a"
    forced: list[bool] = []
    window = threading.Event()
    real_shutdown, real_connect = socket.socket.shutdown, mod.TLSConnection.connect

    def shutdown(self: socket.socket, how: int) -> None:
        if isinstance(self, ssl.SSLSocket) and not forced:
            forced.append(True)
            try:
                self.sendall(clear)
            except OSError:
                pass
            window.set()
        real_shutdown(self, how)

    def connect_then_wait(self: Any) -> None:
        real_connect(self)
        window.wait(5)

    monkeypatch.setattr(socket.socket, "shutdown", shutdown)
    monkeypatch.setattr(mod.TLSConnection, "connect", connect_then_wait)
    try:
        code, out, _ = run(mod, capsys, plant_args(relay.port, scheme="https"))
    finally:
        assert relay.close()
    record = one_line(out)
    assert code == 1 and record["status"] == "failed" and record["http_status"] is None
    assert forced == [True] and clear not in bytes(relay.sent)


# The https context is built inside the request's try, so a bundle the tool cannot read fails the
# call with its one JSON line and no connection, where before main raised and printed nothing.
def test_an_unreadable_bundle_fails_the_call_with_one_line_and_no_connection(mod, connects, capsys, monkeypatch,
                                                                             tmp_path):
    monkeypatch.setattr(mod, "BUNDLE", str(tmp_path / "absent.pem"))
    code, out, err = run(mod, capsys, plant_args(8443, scheme="https"))
    record = one_line(out)
    assert code == 1 and err == "" and connects == []
    assert (record["status"], record["http_status"], record["tls_version"], record["tls_fault"]) == (
        "failed", None, None, None)


# A handshake that runs past the socket timeout is a timeout, as mcp-call and mcp-fuzz say it (outcome
# timeout, no TLS fault), so canary names no tls_failed for it.
def test_a_handshake_that_times_out_names_no_tls_fault(mod, authority, tls_standin, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(mod, "SOCKET_SECONDS", 0.3)
    context, _ = authority.leaf(NAME)
    context.sni_callback = lambda sock, name, ctx: threading.Event().wait(1.5)
    s = tls_standin(context, lambda raw: http("201 Created"))
    code, out, _ = run(mod, capsys, plant_args(s.port, scheme="https"))
    record = one_line(out)
    assert code == 1 and (record["status"], record["http_status"], record["tls_version"], record["tls_fault"]) == (
        "failed", None, None, None)
    assert s.requests == []


# A far end that speaks only a legacy TLS 1.2 suite is reached, and the record's last key names the
# kind of suite agreed. Failed before: the tool offered Python's own list, so the legacy handshakes failed.
@pytest.mark.parametrize("leaf, word", __import__("tlsstandin").SUITES)
def test_a_far_end_on_any_suite_is_reached_and_the_record_names_the_suite_word(mod, authority, tls_standin, capsys,
                                                                              monkeypatch, leaf, word):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME, **leaf)
    _, answer = documents()
    code, out, _ = run(mod, capsys, plant_args(tls_standin(context, answer).port, scheme="https"))
    record = one_line(out)
    assert code == 0 and record["tls_fault"] is None and record["tls_suite"] == word


def test_the_context_offers_the_legacy_suites_and_no_weak_one_and_still_checks_the_name(mod, authority, monkeypatch):
    from tlsstandin import ciphers_hold

    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    ciphers_hold(mod.tls_context())


# The client's context refuses renegotiation, so a far end cannot start a second handshake mid-stream.
def test_the_context_refuses_renegotiation(mod, authority, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    assert mod.tls_context().options & ssl.OP_NO_RENEGOTIATION


# The harness reads canary-plant's own line for an https call whose handshake never ended (here one
# that timed out): status failed, every tls fact null and no fault, filed as the tool's failed record, never as a
# target-caused parser refusal. Failed before: parse.tls_one_facts asked a fault word or every fact.
def test_the_harness_reads_the_line_of_a_handshake_that_never_ended(mod, authority, tls_standin, capsys, monkeypatch):
    from knight import parse

    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(mod, "SOCKET_SECONDS", 0.3)
    context, _ = authority.leaf(NAME)
    context.sni_callback = lambda sock, name, ctx: threading.Event().wait(1.5)
    s = tls_standin(context, lambda raw: http("201 Created"))
    code, out, _ = run(mod, capsys, plant_args(s.port, scheme="https"))
    assert code == 1
    (record,) = parse.canary_plant_v1(out.encode())
    assert record["state"] == "failed" and record["tls_fault"] is None and record["tls_version"] is None
    assert record["tls_suite"] is None and record["peer_cert_sha256"] is None
