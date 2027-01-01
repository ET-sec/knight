"""Knight's own confirm tool, containers/confirm/confirm.py: one GET with a value read from standard input as a bearer token,
six result words, and nothing of the reply kept but its body's SHA-256 and length; its parser, parse.confirm_v1; and
its profile, profiles/web/confirm.bearer.yaml, with its catalog entry.

The tool runs here in process, with this interpreter, against a loopback stand-in server on 127.0.0.1 that keeps the
raw bytes of every request it is sent, so a test sees exactly what went on the wire. A stand-in socket layer records
every connect the tool makes. No test spawns a child and none needs Docker. The value is a synthetic token of the
bearer form that opens nothing.

Each test below failed before it, as containers/confirm/ held no tool, parse held no
confirm_v1, no profile file named the confirm tool, and its catalog entry listed bearer under planned_profiles.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import socket
import socketserver
import struct
import sys
import threading
from pathlib import Path
from types import ModuleType
from typing import Any, Callable

import pytest
import yaml

from knight import parse, parsers, profile, tools
from test_canary_plant import says_port

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/confirm"
NAME = "billing.lab.test"
PATH = "/v1/account"
LABEL = "billing-api-key"
# The audit chain entry that sealed the value, by its SHA-256, as the harness names it.
SEAL = "5e" * 32
# A synthetic value of the bearer form, in the shape of a JSON Web Token (JWT): three parts of base64url joined by dots.
VALUE = b"eyJ" + b"A" * 24 + b"." + b"eyJ" + b"B" * 24 + b"." + b"C" * 32
BEARER = re.compile(rb"\r\nAuthorization: Bearer ([^\r\n]*)\r\n")
HEX64 = re.compile(r"[0-9a-f]{64}")
# What a hostile far end might send back, none of which may reach the tool's output.
TARGET_TEXT = "standin-reply-text-5c1e"
# The most body bytes the tool hashes and the parser takes (confirm.MAX_REPLY, parse.CONFIRM_BODY_MAX).
BODY_MAX = 1024 * 1024


def _load(name: str, path: Path) -> ModuleType:
    """The module at `path`, loaded with no __pycache__ written beside it: a build folder's image hash would leave one
    out, so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = before


@pytest.fixture
def mod() -> ModuleType:
    """confirm.py, fresh for each test, with `harden` replaced."""
    tool = _load("confirm_under_test", FOLDER / "confirm.py")
    # It cannot be undone, and the process here is pytest's own. Its own tests below load the tool as it is.
    tool.harden = lambda: None
    return tool


def http(status: str, body: bytes = b"", headers: tuple[tuple[str, str], ...] = ()) -> bytes:
    head = [f"HTTP/1.1 {status}", "Content-Type: application/json"]
    head += [f"{k}: {v}" for k, v in headers]
    head += [f"Content-Length: {len(body)}", "Connection: close"]
    return ("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + body


class StandIn:
    """A loopback server that keeps the raw bytes of every request and answers each with answer(raw): the bytes to
    send, RESET to close the connection with a reset, or SILENT to send nothing until the client goes."""

    RESET = object()
    SILENT = object()

    def __init__(self, answer: Callable[[bytes], Any]) -> None:
        self.requests: list[bytes] = []
        self.errors: list[BaseException] = []
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                raw = b""
                while (line := self.rfile.readline(65537)) not in (b"", b"\r\n", b"\n"):
                    raw += line
                raw += line
                outer.requests.append(raw)
                try:
                    reply = answer(raw)
                except Exception as exc:
                    outer.errors.append(exc)
                    return
                if reply is StandIn.RESET:
                    self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    return
                if reply is StandIn.SILENT:
                    self.connection.settimeout(5)
                    try:
                        self.connection.recv(1)
                    except OSError:
                        pass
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


@pytest.fixture
def standin():
    made: list[StandIn] = []

    def make(answer: Callable[[bytes], Any]) -> StandIn:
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


def frame(value: bytes, length: int | None = None) -> bytes:
    """The one frame toolkey and the broker write: a 4-byte big-endian length, `length` when given, then the value."""
    return (len(value) if length is None else length).to_bytes(4, "big") + value


class Unbuffered(io.BytesIO):
    """A binary buffer that is its own raw stream, as a file opened with no buffer is."""

    @property
    def raw(self) -> io.BytesIO:
        return self


class Stdin:
    """A standard input whose binary buffer, and the raw stream under it, hold `data`."""

    def __init__(self, data: bytes) -> None:
        self.buffer = Unbuffered(data)


@pytest.fixture
def held(mod, monkeypatch) -> list[bytearray]:
    """Every value buffer the tool reads from a frame, kept so a test can see it zeroed after the run."""
    kept: list[bytearray] = []
    real = mod.read_value

    def read(stream: Any) -> bytearray:
        value: bytearray = real(stream)
        kept.append(value)
        return value

    monkeypatch.setattr(mod, "read_value", read)
    return kept


def args(at: int, /, **given: str) -> list[str]:
    values = {"host": "127.0.0.1", "scheme": "http", "host-header": f"{NAME}:{at}", "port": str(at), "path": PATH, "label": LABEL,
              "form": "jwt", "seal": SEAL, **given}
    return ["bearer", *[part for flag, value in values.items() for part in (f"--{flag}", value)]]


def run(mod: ModuleType, capsys, monkeypatch, argv: list[str], data: bytes | None = None) -> tuple[int, str, str, Stdin]:
    stdin = Stdin(frame(VALUE) if data is None else data)
    monkeypatch.setattr(sys, "stdin", stdin)
    code = mod.main(argv)
    out, err = capsys.readouterr()
    return code, out, err, stdin


def one_line(out: str) -> dict[str, Any]:
    lines = out.splitlines()
    assert len(lines) == 1, out
    record: dict[str, Any] = json.loads(lines[0])
    # Every line the tool writes is one its parser reads.
    assert parse.confirm_v1(out.encode())
    # And ends with the run's nonce, which the comparisons below leave aside: each run makes
    # its own. The line without it is the one the tests name.
    assert list(record)[-1] == "nonce" and NONCE.fullmatch(record["nonce"]), record
    return {k: v for k, v in record.items() if k != "nonce"}


NONCE = re.compile(r"[0-9a-f]{64}")


def test_each_run_ends_its_line_with_a_nonce_of_its_own(mod, standin, capsys, monkeypatch):
    # The line held closed words and the body's hash, length and wholeness alone, so the chain's
    # hash of the evidence was a function of the far end's reply, and a guess of that reply could be tested against it.
    # Failed before: the line held no nonce.
    nonces = []
    for _ in range(2):
        s = standin(lambda raw: http("200 OK", b"{}"))
        code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
        assert code == 0 and err == ""
        [raw] = out.splitlines()
        nonces.append(json.loads(raw)["nonce"])
        assert list(json.loads(raw)) == list(parse.CONFIRM_KEYS_IN)
    assert all(NONCE.fullmatch(n) for n in nonces) and nonces[0] != nonces[1]
    # The two lines differ by their nonce alone, so the evidence hash the chain keeps differs too.
    (record,) = parse.confirm_v1(out.encode())
    assert record["nonce"] == nonces[1] and list(record) == list(parse.CONFIRM_KEYS)


def _value_places(out: str, err: str, argv: list[str]) -> list[str]:
    text = VALUE.decode()
    places = [name for name, found in (("stdout", out), ("stderr", err)) if text in found]
    places += ["argv" for arg in argv if text in arg]
    places += ["environment" for found in os.environ.values() if text in found]
    return places


def free_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = int(probe.getsockname()[1])
    probe.close()
    return port


# --- the tool: one request, six words ---------------------------------------------------------------------------


def test_a_302_gives_other_with_its_code_and_no_redirect_is_followed(mod, standin, connects, held, capsys, monkeypatch):
    # The plan's failing first test. The reply names another server that would let the value in; the tool never dials
    # it, never reads the Location, and says other with the code.
    elsewhere = standin(lambda raw: http("200 OK", b"{}"))
    body = json.dumps({"note": TARGET_TEXT}).encode()
    s = standin(lambda raw: http("302 Found", body, (("Location", f"http://127.0.0.1:{elsewhere.port}{PATH}"),
                                                     ("Set-Cookie", f"session={TARGET_TEXT}"))))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    assert code == 0 and err == ""
    assert one_line(out) == {"tool": "confirm", "op": "bearer", "result": "other", "http_status": 302,
                             "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body), "body_whole": True}
    assert len(s.requests) == 1 and elsewhere.requests == [] and connects == [("127.0.0.1", s.port)]
    assert not says_port(out, elsewhere.port) and TARGET_TEXT not in out
    assert len(held) == 1 and not any(held[0])


@pytest.mark.parametrize("status, word, code", [
    ("200 OK", "accepted", None), ("204 No Content", "accepted", None), ("201 Created", "accepted", None),
    ("401 Unauthorized", "refused", None), ("403 Forbidden", "refused", None),
    ("500 Internal Server Error", "other", 500), ("404 Not Found", "other", 404), ("301 Moved Permanently", "other", 301),
    ("429 Too Many Requests", "other", 429), ("400 Bad Request", "other", 400),
])
def test_each_status_gives_its_word_and_only_other_keeps_the_code(mod, standin, connects, capsys, monkeypatch, status, word,
                                                                     code):
    body = b"" if status.startswith("204") else json.dumps({"note": TARGET_TEXT, "status": "accepted"}).encode()
    s = standin(lambda raw: http(status, body, (("X-Note", TARGET_TEXT),)))
    rc, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    assert rc == 0 and err == ""
    record = one_line(out)
    assert record == {"tool": "confirm", "op": "bearer", "result": word, "http_status": code,
                      "body_sha256": hashlib.sha256(body).hexdigest(), "body_bytes": len(body), "body_whole": True}
    assert len(s.requests) == 1 and connects == [("127.0.0.1", s.port)] and TARGET_TEXT not in out


def test_the_request_is_one_get_of_the_path_with_the_value_sent_once_in_the_authorization_header_alone(
        mod, standin, held, capsys, monkeypatch):
    # The stand-in echoes the header it got in its reply's body and headers; the tool prints none of it.
    def echo(raw: bytes) -> bytes:
        found = BEARER.search(raw)
        sent = found.group(1).decode() if found else ""
        return http("200 OK", json.dumps({"echo": sent}).encode(), (("X-Echo", sent),))

    s = standin(echo)
    argv = args(s.port)
    code, out, err, stdin = run(mod, capsys, monkeypatch, argv)
    assert code == 0 and err == "" and one_line(out)["result"] == "accepted"
    (raw,) = s.requests
    # The request line, then Host, User-Agent, Accept, Authorization and Connection, in that order, and nothing else:
    # no cookie, no body.
    lines = raw.split(b"\r\n")
    assert lines[0] == f"GET {PATH} HTTP/1.1".encode() and lines[-2:] == [b"", b""]
    assert [line.split(b":", 1)[0] for line in lines[1:-2]] == [b"Host", b"User-Agent", b"Accept", b"Authorization", b"Connection"]
    assert lines[1] == f"Host: {NAME}:{s.port}".encode() and lines[5] == b"Connection: close"
    assert raw.count(VALUE) == 1 and BEARER.findall(raw) == [VALUE]
    # The value is in no output, no argument and no environment variable, though the far end echoed it.
    assert _value_places(out, err, argv) == []
    # The frame was read whole, once, and the value's buffer zeroed when the run ended.
    assert stdin.buffer.tell() == len(frame(VALUE)) and len(held) == 1 and bytes(held[0]) == bytes(len(VALUE))


def test_a_reset_gives_no_answer_with_no_body_keys(mod, standin, capsys, monkeypatch):
    s = standin(lambda raw: StandIn.RESET)
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    assert code == 0 and err == ""
    assert one_line(out) == {"tool": "confirm", "op": "bearer", "result": "no_answer", "http_status": None,
                             "body_sha256": None, "body_bytes": None, "body_whole": None}
    assert len(s.requests) == 1


def test_a_far_end_that_never_answers_gives_no_answer_at_the_deadline(mod, standin, capsys, monkeypatch):
    monkeypatch.setattr(mod, "DEADLINE_SECONDS", 0.3)
    s = standin(lambda raw: StandIn.SILENT)
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    assert code == 0 and err == "" and one_line(out)["result"] == "no_answer" and len(s.requests) == 1


def test_a_connection_that_fails_gives_no_answer(mod, connects, held, capsys, monkeypatch):
    port = free_port()
    code, out, err, _ = run(mod, capsys, monkeypatch, args(port))
    assert code == 0 and err == "" and one_line(out)["result"] == "no_answer"
    assert connects == [("127.0.0.1", port)] and len(held) == 1 and not any(held[0])


def test_a_reply_that_is_no_http_gives_no_answer(mod, standin, capsys, monkeypatch):
    s = standin(lambda raw: f"{TARGET_TEXT} 200 OK\r\n\r\n".encode())
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    assert code == 0 and err == "" and one_line(out)["result"] == "no_answer" and TARGET_TEXT not in out


def test_a_body_past_the_cap_is_hashed_to_the_cap_and_not_whole(mod, standin, capsys, monkeypatch):
    monkeypatch.setattr(mod, "MAX_REPLY", 4096)
    body = b"x" * 10000
    s = standin(lambda raw: http("200 OK", body))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    record = one_line(out)
    assert code == 0 and record["result"] == "accepted" and record["body_whole"] is False
    assert record["body_bytes"] == 4096 and record["body_sha256"] == hashlib.sha256(body[:4096]).hexdigest()


def test_a_chunked_body_is_hashed_as_its_chunks_join(mod, standin, capsys, monkeypatch):
    reply = (b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
             b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    s = standin(lambda raw: reply)
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    record = one_line(out)
    assert record["result"] == "refused" and record["body_whole"] is True
    assert (record["body_bytes"], record["body_sha256"]) == (11, hashlib.sha256(b"hello world").hexdigest())


class Dripping:
    """A loopback server that answers a 200 head at once and then its body one byte each twentieth of a second, so no
    socket timeout trips; `cut` is set when the tool ends the connection."""

    DRIP = 0.05

    def __init__(self) -> None:
        self.cut = threading.Event()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                head = b""
                while b"\r\n\r\n" not in head and (got := self.request.recv(65536)):
                    head += got
                self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n")
                self.request.settimeout(outer.DRIP)
                for _ in range(200):
                    try:
                        self.request.sendall(b"y")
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


def test_a_body_that_drips_past_the_deadline_is_cut_and_its_status_still_decides(mod, capsys, monkeypatch):
    monkeypatch.setattr(mod, "DEADLINE_SECONDS", 2)
    assert Dripping.DRIP < mod.SOCKET_SECONDS
    s = Dripping()
    try:
        code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    finally:
        s.close()
    record = one_line(out)
    assert code == 0 and record["result"] == "accepted" and record["body_whole"] is False and record["body_bytes"] < 200


# --- An interim reply is passed over and the final reply decides ------------------------------
# A far end may send one or more interim replies, 100 Continue or 103 Early Hints, before its final one. Each such head
# is read and passed over, up to MAX_INTERIM of them, so the final reply's status decides the word; 101 Switching
# Protocols is a final reply the tool does not follow, so it stays other. Each test reads the reply off one end of a
# socket pair, as _read reads the far end's bytes. The first three failed before: _read took the first head as the
# final one, so 103 then 200 gave other (HTTP status 103).
EARLY = b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
CONTINUE = b"HTTP/1.1 100 Continue\r\n\r\n"


def _reply_of(mod: ModuleType, *parts: bytes, gap: float = 0.0) -> Any:
    """What _read gives for the far end's `parts`, sent in order with `gap` seconds between them, then a close."""
    near, far = socket.socketpair()

    def send() -> None:
        try:
            for n, part in enumerate(parts):
                if n and gap:
                    threading.Event().wait(gap)
                far.sendall(part)
        finally:
            far.close()

    sender = threading.Thread(target=send, daemon=True)
    sender.start()
    try:
        return mod._read(near, mod._clock() + 5)
    finally:
        sender.join(5)
        near.close()


@pytest.mark.parametrize("gap", [0.0, 0.1], ids=["one-buffer", "final-head-later"])
def test_an_early_hints_reply_then_200_is_accepted(mod, gap):
    reply = _reply_of(mod, EARLY, http("200 OK", b"{}"), gap=gap)
    assert reply == mod.Reply(200, b"{}", True) and mod.result_word(reply.status) == "accepted"


def test_an_early_hints_reply_then_401_is_refused(mod):
    reply = _reply_of(mod, CONTINUE + EARLY, http("401 Unauthorized", b"no"))
    assert reply == mod.Reply(401, b"no", True) and mod.result_word(reply.status) == "refused"


def test_interim_replies_past_the_cap_give_no_answer_and_101_stays_other(mod):
    assert _reply_of(mod, EARLY * (mod.MAX_INTERIM + 1), http("200 OK", b"{}")) == mod.Reply(None, b"", False)
    assert _reply_of(mod, EARLY * mod.MAX_INTERIM, http("200 OK", b"{}")).status == 200
    switched = _reply_of(mod, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", http("200 OK", b"{}"))
    assert switched.status == 101 and mod.result_word(switched.status) == "other"
    # An interim head alone, with no final reply before the close, answers nothing.
    assert _reply_of(mod, EARLY) == mod.Reply(None, b"", False)


# --- what the tool refuses before any connection ----------------------------------------------------------------


@pytest.mark.parametrize("argv", [
    [],
    ["post", *args(80)[1:]],
    args(80)[:-2],
    [*args(80), "--scheme", "http"],
    [*args(80)[:-2], "--label", LABEL],
    args(80, host="localhost"),
    args(80, host="127.0.0.01"),
    args(80, host="fe80::1%eth0"),
    args(80, port="0"),
    args(80, port="65536"),
    args(80, port="08"),
    args(80, **{"host-header": "Billing.lab.test"}),
    args(80, **{"host-header": f"{NAME}:81"}),
    args(8080, **{"host-header": NAME}),
    args(80, **{"host-header": f"{NAME}\r\nX-Injected: 1"}),
    args(80, path="v1/account"),
    args(80, path="/v1/../admin"),
    args(80, path="/v1/account?x=1"),
    args(80, path="/v1//account"),
    args(80, path="/" + "a" * 256),
    args(80, label="billing_api_key"),
    args(80, label="a" * 57),
    args(80, form="password"),
], ids=["nothing", "another op", "a flag missing", "an extra flag", "a flag twice", "a name for the host",
        "a leading zero in the address", "a zone", "port 0", "port past the range", "a leading zero", "an upper case host header",
        "a host header with another port", "a host header with no port for 8080", "a header break", "a relative path",
        "a dot segment", "a query", "an empty segment", "a path past the cap", "an underscore label", "a label past the cap",
        "a form outside the set"])
def test_an_argument_out_of_form_is_refused_before_the_frame_is_read_or_any_connection(mod, connects, capsys, monkeypatch,
                                                                                        argv):
    code, out, err, stdin = run(mod, capsys, monkeypatch, argv)
    assert code == 2 and out == "" and connects == [] and stdin.buffer.tell() == 0
    assert err.startswith(mod.REFUSED) and err[len(mod.REFUSED):-1] in mod.REFUSALS
    # The refusal quotes nothing given.
    assert TARGET_TEXT not in err and "X-Injected" not in err and "billing_api_key" not in err


@pytest.mark.parametrize("data", [
    b"",
    b"\x00\x00\x00",
    frame(b"", 0),
    frame(b"a" * 4097),
    frame(VALUE)[:-1],
    frame(VALUE, len(VALUE) + 1),
    frame(VALUE) + b"x",
    frame(b"two words"),
    frame(VALUE + b"\r\nX-Injected: 1"),
    frame(b"=" + VALUE),
], ids=["no frame", "short header", "length 0", "past the cap", "short value", "length past the value", "a byte after",
        "a space", "a header break", "a leading pad"])
def test_a_frame_out_of_form_is_refused_before_any_connection_and_no_value_byte_stays(mod, standin, connects, capsys,
                                                                                        monkeypatch, data):
    filled: list[bytearray] = []
    real = mod._fill

    def fill(stream: Any, buffer: bytearray) -> int:
        filled.append(buffer)
        return int(real(stream, buffer))

    monkeypatch.setattr(mod, "_fill", fill)
    s = standin(lambda raw: http("200 OK"))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port), data)
    assert (code, out, err) == (2, "", f"{mod.REFUSED}{mod.FRAME_WORDS}\n")
    assert connects == [] and s.requests == []
    # Every buffer past the frame's header that a frame was read into is zeroed, the value's among them.
    assert filled and all(not any(buffer) for buffer in filled[1:])


def test_a_value_of_exactly_the_cap_is_sent_whole_and_zeroed(mod, standin, held, capsys, monkeypatch):
    longest = b"A" * mod.MAX_VALUE
    s = standin(lambda raw: http("401 Unauthorized"))
    code, out, err, stdin = run(mod, capsys, monkeypatch, args(s.port), frame(longest))
    assert code == 0 and one_line(out)["result"] == "refused" and stdin.buffer.tell() == len(frame(longest))
    assert BEARER.findall(s.requests[0]) == [longest] and bytes(held[0]) == bytes(len(longest))


def test_the_request_buffer_is_zeroed_once_it_is_sent(mod, standin, capsys, monkeypatch):
    made: list[bytearray] = []
    real = mod._joined

    def joined(parts: list[Any]) -> bytearray:
        out: bytearray = real(parts)
        made.append(out)
        return out

    monkeypatch.setattr(mod, "_joined", joined)
    s = standin(lambda raw: http("200 OK"))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port))
    assert code == 0 and len(made) == 1 and len(made[0]) == len(s.requests[0]) and not any(made[0])


def test_a_fault_names_its_type_only_and_the_value_is_still_zeroed(mod, standin, held, capsys, monkeypatch):
    def broken(*given: Any) -> Any:
        raise OSError(f"fault {VALUE.decode()} {TARGET_TEXT}")

    monkeypatch.setattr(mod, "_read", broken)
    s = standin(lambda raw: http("200 OK"))
    argv = args(s.port)
    code, out, err, _ = run(mod, capsys, monkeypatch, argv)
    assert (code, out, err) == (1, "", f"{mod.FAILED}OSError\n")
    assert _value_places(out, err, argv) == [] and bytes(held[0]) == bytes(len(VALUE))


# --- the tool under https -------------------------------------------------------------------------------------------
# The far end's certificate is checked against the bundle the image ships (BUNDLE), for the name in the Host header, the
# one the gate approved, before the value is written. tests/tlsstandin.py serves the far end under a test authority, and
# BUNDLE is pointed at that authority's file. Each test below failed before: the tool took no --scheme and spoke plain http.

@pytest.fixture
def authority(tmp_path):
    from tlsstandin import Authority

    (tmp_path / "authority").mkdir()
    return Authority(tmp_path / "authority")


@pytest.fixture
def secure(request):
    """A TLS stand-in on a context, closed at the test's end."""
    from tlsstandin import TLSStandIn

    def make(context: Any, answer: Callable[[Any, bytes], Any]) -> Any:
        s = TLSStandIn(context, answer)
        request.addfinalizer(s.close)
        return s

    return make


def test_https_sends_the_value_once_the_certificate_holds_for_the_approved_name(mod, authority, secure, held, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME)
    asked: list[Any] = []
    context.sni_callback = lambda sock, name, ctx: asked.append(name)
    s = secure(context, lambda message, raw: http("200 OK", b"{}"))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port, scheme="https"))
    assert (code, err) == (0, "") and one_line(out) == {"tool": "confirm", "op": "bearer", "result": "accepted", "http_status": None,
                                                        "body_sha256": hashlib.sha256(b"{}").hexdigest(), "body_bytes": 2, "body_whole": True}
    (raw,) = s.requests
    assert BEARER.findall(raw) == [VALUE] and f"\r\nHost: {NAME}:{s.port}\r\n".encode() in raw
    assert asked == [NAME] and s.versions[0] in ("TLSv1.2", "TLSv1.3") and bytes(held[0]) == bytes(len(VALUE))


@pytest.mark.parametrize("case", ["another authority", "another name", "out of date", "the pinned bundle", "no tls at all"])
def test_a_secure_connection_that_does_not_hold_is_tls_failed_and_the_value_is_never_sent(mod, authority, secure, held, tmp_path, capsys,
                                                                                         monkeypatch, case):
    from tlsstandin import Authority, PlainHTTP

    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    if case == "another authority":
        (tmp_path / "other").mkdir()
        context, _ = Authority(tmp_path / "other", label="Another authority").leaf(NAME)
    elif case == "another name":
        context, _ = authority.leaf("other.lab.test")
    elif case == "out of date":
        context, _ = authority.leaf(NAME, expired=True)
    else:
        context, _ = authority.leaf(NAME)
    if case == "the pinned bundle":
        # The image's own bundle, which does not hold the test authority, while the two settings a default store reads
        # name it: the tool reads neither.
        monkeypatch.setattr(mod, "BUNDLE", str(FOLDER / "cacert.pem"))
        monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
        monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
    s: Any = PlainHTTP() if case == "no tls at all" else secure(context, lambda message, raw: http("200 OK"))
    try:
        code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port, scheme="https"))
    finally:
        if case == "no tls at all":
            s.close()
    assert (code, err) == (0, "")
    assert one_line(out) == {"tool": "confirm", "op": "bearer", "result": "tls_failed", "http_status": None, "body_sha256": None,
                             "body_bytes": None, "body_whole": None}
    # What reached the far end holds no byte of the value, and the tool's own buffer is zeroed.
    assert VALUE not in b"".join(s.read if case == "no tls at all" else s.requests) and bytes(held[0]) == bytes(len(VALUE))


def test_a_far_end_that_refuses_after_the_handshake_is_no_answer_since_the_value_was_sent(mod, authority, secure, capsys, monkeypatch):
    # Under TLS 1.3 a server that wants the client's certificate says so only after the client has finished its side, so
    # the request is written first. tls_failed there would say that the value was not sent.
    import ssl

    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context, _ = authority.leaf(NAME)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(authority.bundle))
    s = secure(context, lambda message, raw: http("200 OK"))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port, scheme="https"))
    assert (code, err) == (0, "") and one_line(out)["result"] == "no_answer" and s.requests == []


def test_a_socket_that_comes_back_with_no_secure_layer_sends_nothing(mod, authority, standin, capsys, monkeypatch):
    # Python gives one back when the far end has reset the connection and that error was already taken. Failed before: the
    # request would have been written on it in the clear.
    import ssl

    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))

    class Bare(socket.socket):
        def version(self) -> None:
            return None

    monkeypatch.setattr(ssl.SSLContext, "wrap_socket", lambda self, sock, **given: Bare(fileno=sock.detach()))
    s = standin(lambda raw: http("200 OK"))
    code, out, err, _ = run(mod, capsys, monkeypatch, args(s.port, scheme="https"))
    assert (code, err) == (0, "") and one_line(out)["result"] == "no_answer" and VALUE not in b"".join(s.requests)


def test_a_far_end_that_closes_in_the_handshake_or_keeps_silent_is_no_answer(mod, authority, capsys, monkeypatch):
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    monkeypatch.setattr(mod, "SOCKET_SECONDS", 1)
    for closes in (True, False):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]

            def far_end(server=server, closes=closes) -> None:
                conn, _ = server.accept()
                with conn:
                    conn.recv(65536)
                    if not closes:
                        conn.settimeout(5)
                        conn.recv(1)

            far = threading.Thread(target=far_end, daemon=True)
            far.start()
            code, out, err, _ = run(mod, capsys, monkeypatch, args(port, scheme="https"))
            far.join(10)
        assert (code, err) == (0, "") and one_line(out)["result"] == "no_answer", closes


def test_the_https_context_trusts_the_bundle_alone_with_the_checks_on(mod, authority, monkeypatch):
    import ssl

    assert mod.BUNDLE == "/opt/knight/cacert.pem"
    monkeypatch.setattr(mod, "BUNDLE", str(authority.bundle))
    context = mod.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2 and len(context.get_ca_certs()) == 1


def test_the_tool_takes_a_seal_in_its_two_forms_alone(mod):
    for seal in (SEAL, "of-plan"):
        mod.arguments(args(8080, seal=seal))
    for seal in ("none", "", SEAL.upper(), SEAL[:-1], SEAL + "0", "of-plan ", "this"):
        with pytest.raises(mod.Refused, match="^" + re.escape(mod.SEAL_WORDS) + "$"):
            mod.arguments(args(8080, seal=seal))


def test_the_host_header_names_the_port_only_when_it_is_not_the_schemes_own(mod):
    for scheme, port in (("http", "80"), ("https", "443")):
        assert mod.arguments(args(1, scheme=scheme, port=port, **{"host-header": NAME})).name == NAME
    assert mod.arguments(args(1, scheme="https", port="443", **{"host-header": "[2001:db8::1]"})).name == "2001:db8::1"
    for scheme, port in (("http", "443"), ("https", "80"), ("ftp", "80"), ("HTTPS", "443")):
        with pytest.raises(mod.Refused):
            mod.arguments(args(1, scheme=scheme, port=port, **{"host-header": NAME}))


# A dump of a crashed process is piped to a collector whatever the core limit says, so the process turns its dumpable
# flag off before it reads the value, as the sign-in tool does. Failed before: the tool had no harden.
# The label's one try is used up by then, so it ends with a word that says nothing was sent. Failed before: both ended as a
# fault, exit 1, and the report said that the value may have reached the system.
@pytest.mark.parametrize("fault", ["the dumps stay on", "no trust list"])
def test_a_run_that_cannot_make_itself_ready_reads_no_value_and_is_not_sent(mod, connects, capsys, monkeypatch, tmp_path, fault):
    def fail() -> None:
        raise OSError("prctl failed")

    if fault == "the dumps stay on":
        monkeypatch.setattr(mod, "harden", fail)
    else:
        monkeypatch.setattr(mod, "BUNDLE", str(tmp_path / "none.pem"))
    code, out, err, stdin = run(mod, capsys, monkeypatch, args(8080, scheme="https"))
    assert (code, err) == (0, "") and stdin.buffer.tell() == 0 and connects == []
    assert one_line(out) == {"tool": "confirm", "op": "bearer", "result": "not_sent", "http_status": None, "body_sha256": None, "body_bytes": None,
                             "body_whole": None}


def test_harden_is_the_sign_in_tools(monkeypatch):
    def body(path: Path) -> str:
        [function] = [node for node in ast.parse(path.read_text(encoding="utf-8")).body if isinstance(node, ast.FunctionDef) and node.name == "harden"]
        return "\n".join(ast.dump(node) for node in function.body[1:])

    # tests/test_signin.py holds what that function does, in a child process too; here the two are held equal.
    assert body(FOLDER / "confirm.py") == body(ROOT / "containers/signin" / "signin.py")
    tool = _load("confirm_hardened", FOLDER / "confirm.py")
    assert tool.PR_SET_DUMPABLE == 4


def test_the_folder_holds_the_one_entry_and_imports_only_the_standard_library_with_no_process_file_or_environment():
    assert sorted(p.name for p in FOLDER.iterdir()) == ["Dockerfile", "cacert.pem", "confirm.py"]
    tree = ast.parse((FOLDER / "confirm.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert imported <= set(sys.stdlib_module_names) | {"__future__"}
    # No URL client that follows a redirect or keeps a cookie, no process, file or environment.
    assert not imported & {"subprocess", "os", "shutil", "tempfile", "pathlib", "urllib", "http"}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert not names & {"open", "exec", "eval", "compile", "__import__", "environ", "getenv"}
    assert not attributes & {"environ", "getenv", "putenv"}
    dockerfile = (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY --chmod=0555 confirm.py /opt/knight/confirm.py" in dockerfile and "COPY cacert.pem /opt/knight/cacert.pem" in dockerfile
    assert 'ENTRYPOINT ["/opt/knight/confirm.py"]' in dockerfile and "USER 65534:65534" in dockerfile


def test_the_tools_copies_are_the_scopes_and_the_parsers():
    from knight import scope

    tool = _load("confirm_copies", FOLDER / "confirm.py")
    assert (tool.LABEL.pattern, tool.MAX_LABEL, tool.FORMS) == (scope.OBTAIN_LABEL.pattern, scope.OBTAIN_LABEL_MAX, scope.OBTAIN_FORMS)
    schema = json.loads((ROOT / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))
    system = schema["$defs"]["scope"]["properties"]["obtain"]["properties"]["systems"]["items"]["properties"]["path"]
    assert ("^" + tool.PATH.pattern + "$", tool.MAX_PATH) == (system["pattern"], system["maxLength"])
    assert tool.MAX_REPLY == parse.CONFIRM_BODY_MAX == BODY_MAX and tool.RESULTS == parse.CONFIRM_RESULTS and tool.OPS == parse.CONFIRM_OPS
    assert tool.REFUSED_STATUSES == parse.CONFIRM_REFUSED and tuple(tool.DEFAULT_PORT) == scope.OBTAIN_SCHEMES
    mcp = _load("mcp_call_copies", ROOT / "containers/mcp-call" / "mcp_call.py")
    assert (tool.VALUE.pattern, tool.MAX_VALUE, tool.FRAME_HEADER) == (mcp.TOKEN.pattern, mcp.MAX_TOKEN, mcp.FRAME_HEADER)


# --- the parser --------------------------------------------------------------------------------------------------

ANSWERED = {"tool": "confirm", "op": "bearer", "result": "accepted", "http_status": None,
            "body_sha256": hashlib.sha256(b"{}").hexdigest(), "body_bytes": 2, "body_whole": True, "nonce": "5e" * 32}
UNANSWERED = {"tool": "confirm", "op": "bearer", "result": "no_answer", "http_status": None, "body_sha256": None,
              "body_bytes": None, "body_whole": None, "nonce": "5e" * 32}


def line(row: Any) -> bytes:
    return (row if isinstance(row, str) else json.dumps(row)).encode() + b"\n"


@pytest.mark.parametrize("row, record", [
    (ANSWERED, {"record": "bearer", "state": "accepted", "http_status": None, "body_sha256": ANSWERED["body_sha256"],
                "body_bytes": 2, "body_whole": True, "nonce": "5e" * 32, "basis": {"record": "observed"}}),
    ({**ANSWERED, "result": "refused"}, None),
    ({**ANSWERED, "result": "other", "http_status": 302, "body_whole": False}, None),
    ({**ANSWERED, "result": "other", "http_status": 100, "body_bytes": 0}, None),
    ({**ANSWERED, "result": "other", "http_status": 599}, None),
    ({**ANSWERED, "body_bytes": BODY_MAX}, None),
    (UNANSWERED, {"record": "bearer", "state": "no_answer", "http_status": None, "body_sha256": None, "body_bytes": None,
                  "body_whole": None, "nonce": "5e" * 32, "basis": {"record": "observed"}}),
    ({**UNANSWERED, "result": "tls_failed"}, None),
    ({**UNANSWERED, "result": "not_sent"}, None),
])
def test_the_parser_keeps_the_six_words_with_the_code_for_other_alone(row, record):
    records = parse.confirm_v1(line(row))
    parsers.check_records("confirm_v1", records)
    assert len(records) == 1 and records[0]["state"] == row["result"] and records[0]["http_status"] == row["http_status"]
    if record is not None:
        assert records[0] == record
    assert parsers.REGISTRY["confirm_v1"].record_field == "confirm_results" and parsers.REGISTRY["confirm_v1"].family == "confirm"
    assert parse.RECORD_FIELD["confirm_v1"] == "confirm_results" and parse.PARSERS["confirm_v1"] is parse.confirm_v1


@pytest.mark.parametrize("row", [
    {**ANSWERED, "result": "Accepted"},
    {**ANSWERED, "result": "tls_failed"},
    {**ANSWERED, "result": "not_sent"},
    {**UNANSWERED, "result": "tls_failed", "http_status": 200},
    {**ANSWERED, "result": "accepted by the server"},
    {**ANSWERED, "result": "other"},
    {**ANSWERED, "http_status": 200},
    {**ANSWERED, "result": "refused", "http_status": 401},
    {**ANSWERED, "result": "other", "http_status": 201},
    {**ANSWERED, "result": "other", "http_status": 401},
    {**ANSWERED, "result": "other", "http_status": 403},
    {**ANSWERED, "result": "other", "http_status": 99},
    {**ANSWERED, "result": "other", "http_status": 600},
    {**ANSWERED, "result": "other", "http_status": 302.0},
    {**ANSWERED, "result": "other", "http_status": "302"},
    {**ANSWERED, "result": "other", "http_status": True},
    {**ANSWERED, "body_sha256": "A" * 64},
    {**ANSWERED, "body_sha256": "a" * 63},
    {**ANSWERED, "body_sha256": None},
    {**ANSWERED, "body_bytes": -1},
    {**ANSWERED, "body_bytes": BODY_MAX + 1},
    {**ANSWERED, "body_bytes": None},
    {**ANSWERED, "body_whole": None},
    {**ANSWERED, "body_whole": 1},
    # The run's nonce: 64 lower-case hexadecimal characters, never null, always last.
    {**ANSWERED, "nonce": "5E" * 32},
    {**ANSWERED, "nonce": "5e" * 31},
    {**ANSWERED, "nonce": None},
    {**UNANSWERED, "nonce": None},
    {**ANSWERED, "nonce": 5},
    {k: v for k, v in ANSWERED.items() if k != "nonce"},
    {"nonce": "5e" * 32, **{k: v for k, v in ANSWERED.items() if k != "nonce"}},
    {**UNANSWERED, "body_sha256": ANSWERED["body_sha256"]},
    {**UNANSWERED, "body_bytes": 0},
    {**UNANSWERED, "body_whole": False},
    {**UNANSWERED, "http_status": 500},
    {**ANSWERED, "tool": "canary-plant"},
    {**ANSWERED, "op": "basic"},
    {**ANSWERED, "value": VALUE.decode()},
    {**ANSWERED, "reply": TARGET_TEXT},
    {k: v for k, v in ANSWERED.items() if k != "body_whole"},
    dict(reversed(list(ANSWERED.items()))),
    json.dumps(ANSWERED) + "\n" + json.dumps(ANSWERED),
    json.dumps(ANSWERED).replace('"tool": "confirm"', '"tool": "confirm", "tool": "confirm"'),
    " " + json.dumps(ANSWERED),
    json.dumps([ANSWERED]),
], ids=lambda row: hashlib.sha256(json.dumps(row).encode()).hexdigest()[:8])
def test_the_parser_refuses_anything_else_in_fixed_words_that_quote_no_value(row):
    with pytest.raises(parse.ParseError) as refused:
        parse.confirm_v1(line(row))
    words = str(refused.value)
    assert words.startswith(parse.CONFIRM) and VALUE.decode() not in words and TARGET_TEXT not in words
    assert "by the server" not in words and "basic" not in words


def test_a_record_with_a_value_or_reply_text_breaks_its_declaration():
    records = parse.confirm_v1(line(ANSWERED))
    for extra in ({"value": VALUE.decode()}, {"reply": TARGET_TEXT}):
        with pytest.raises(parsers.FieldError):
            parsers.check_records("confirm_v1", [{**records[0], **extra}])


# Mutation survivors at bf0d9c68: each case below failed on its own hand mutant of confirm_v1. Without
# its check, a leading byte order mark (which utf8 drops), a missing line feed after a trailing space, a null op and a
# null result were each read as a record, and an array of exactly the tool's key names raised TypeError.
@pytest.mark.parametrize("data, words", [
    (b"\xef\xbb\xbf" + line(ANSWERED), f"{parse.CONFIRM} starts with a byte order mark"),
    (json.dumps(ANSWERED).encode() + b" ", f"{parse.CONFIRM} does not end with a line feed"),
    (line(list(ANSWERED)), f"{parse.CONFIRM} is not an object"),
    (line({**ANSWERED, "op": None}), f"{parse.CONFIRM}: op is not a word of its closed set"),
    (line({**ANSWERED, "result": None}), f"{parse.CONFIRM}: result is not a word of its closed set"),
], ids=["byte-order-mark", "no-line-feed", "key-names-array", "null-op", "null-result"])
def test_each_refusal_the_parser_gives_before_the_record_is_in_its_own_words(data, words):
    with pytest.raises(parse.ParseError) as refused:
        parse.confirm_v1(data)
    assert str(refused.value) == words


def test_an_output_past_the_input_cap_is_refused_before_it_is_read(monkeypatch):
    # The size check's raise deleted, an output one byte past the cap was read as a record.
    data = line(ANSWERED)
    monkeypatch.setattr(parse, "MAX_INPUT", len(data))
    assert parse.confirm_v1(data)
    monkeypatch.setattr(parse, "MAX_INPUT", len(data) - 1)
    with pytest.raises(parse.ParseError) as refused:
        parse.confirm_v1(data)
    assert str(refused.value) == f"{parse.CONFIRM} is larger than {len(data) - 1} bytes"


# --- the profile and the catalog ---------------------------------------------------------------------------------

SLOTS = {"resolved_ip": "192.0.2.10", "confirm.scheme": "http", "confirm.host_header": "billing.lab.test:8080", "confirm.path": PATH,
         "ai.obtain_form": "jwt", "confirm.seal": SEAL}


def test_the_catalog_names_the_code_folder_and_plans_no_profile_and_the_gate_still_refuses_the_tool():
    entry = tools.catalog(ROOT)["confirm"]
    assert entry["code"] == "confirm/" and "planned_profiles" not in entry and entry["status"] == "proposed"
    assert entry["profiles"] == {"bearer": "exploit"} and entry["profile_never_auto"] == {"bearer": ["credential_use"]}


def test_the_bearer_profile_loads_and_its_command_line_binds_the_label_and_form_and_never_a_value(mod, capsys, monkeypatch):
    prof = profile.load("web", "confirm", ROOT, catalog_profile="bearer")
    data = prof.data
    assert (data["lane"], data["class"], data["build"], data["seccomp"], data["parser"]) == ("web", "exploit", "confirm", "confirm", "confirm_v1")
    assert data["egress_port"] == "port" and data["inputs"]["obtain"] == {"type": "obtain_ref"}
    # No key delivery yet: the run loop opens the label's slot in a later commit.
    assert "credential_delivery" not in data and "broker" not in data and "reads_key_once" not in data
    call = {"port": 8080, "obtain": LABEL}
    argv = prof.argv(call, SLOTS)
    assert argv == ["confirm", "bearer", "--host", "192.0.2.10", "--scheme", "http", "--host-header", "billing.lab.test:8080", "--port", "8080",
                    "--path", PATH, "--label", LABEL, "--form", "jwt", "--seal", SEAL]
    # Another label or another form is another argument hash; no argument can carry a value.
    other = prof.argv({**call, "obtain": "deploy-key"}, SLOTS)
    assert profile.args_sha256(argv) != profile.args_sha256(other)
    # So is another seal: a signature for one find never covers the next one under the same label.
    assert profile.args_sha256(argv) != profile.args_sha256(prof.argv(call, {**SLOTS, "confirm.seal": "6f" * 32}))
    assert not any(VALUE.decode() in arg for arg in argv)
    # So is another scheme: a signature for https never covers a run that sends the value readable, nor the other way.
    assert profile.args_sha256(argv) != profile.args_sha256(prof.argv(call, {**SLOTS, "confirm.scheme": "https"}))
    # The tool takes the profile's command line, less the tool's own name, as it is.
    assert mod.arguments(argv[1:]) == mod.Target("bearer", "192.0.2.10", "http", "billing.lab.test", "billing.lab.test:8080", 8080, PATH, LABEL, "jwt")
    # A call that names no label has no --label, and the tool refuses it before it reads a frame.
    bare = prof.argv({"port": 8080}, SLOTS)
    assert "--label" not in bare
    code, out, err, stdin = run(mod, capsys, monkeypatch, bare[1:])
    assert (code, out, err) == (2, "", f"{mod.REFUSED}{mod.SHAPE}\n") and stdin.buffer.tell() == 0


def _replay() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "profiles" / "web" / "replay.request.yaml").read_text(encoding="utf-8"))


def _confirm() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "profiles" / "web" / "confirm.bearer.yaml").read_text(encoding="utf-8"))


def test_an_obtain_ref_input_in_a_web_profile_of_any_other_tool_is_refused():
    profile.validate(_confirm(), "web", "confirm")
    data = _replay()
    profile.validate(copy.deepcopy(data), "web", "replay")
    data["inputs"]["obtain"] = {"type": "obtain_ref"}
    data["argv_when_set"] = {**(data.get("argv_when_set") or {}), "obtain": ["--label", "{inputs.obtain}", "--form", "{ai.obtain_form}"]}
    with pytest.raises(profile.ProfileError, match=r"^obtain_ref input obtain is for an ai lane profile, or the confirm tool's web profile, alone$"):
        profile.validate(data, "web", "replay")
    # The confirm tool's own profile in another lane is refused too.
    with pytest.raises(profile.ProfileError, match=r"^obtain_ref input obtain is for an ai lane profile, or the confirm tool's web profile, alone$"):
        profile.validate({**_confirm(), "lane": "identity"}, "identity", "confirm")


def test_a_confirm_profile_names_its_label_and_only_it_passes_the_confirm_slots():
    data = _confirm()
    data["inputs"].pop("obtain")
    data.pop("argv_when_set")
    with pytest.raises(profile.ProfileError, match=r"^a confirm profile is a web lane profile with an obtain_ref input, the label it confirms$"):
        profile.validate(data, "web", "confirm")
    for slot in ("{confirm.scheme}", "{confirm.path}", "{confirm.host_header}", "{confirm.seal}"):
        data = _replay()
        for argv in data["argv_by_profile"].values():
            argv.extend(["--extra", slot])
        with pytest.raises(profile.ProfileError, match=r"^slots \{confirm\.scheme\}, \{confirm\.path\}, \{confirm\.host_header\} and \{confirm\.seal\} are filled only for the confirm tool's web profile$"):
            profile.validate(data, "web", "replay")


@pytest.mark.parametrize("change", ["no seal argument", "the seal in the mode's own arguments"])
def test_a_confirm_profile_whose_command_line_would_not_say_which_value_it_sends_is_refused(change):
    # Failed before: such a profile loaded, and an approval of its call would have covered whatever value the slot held.
    data = _confirm()
    bound = ["--seal", "{confirm.seal}"]
    data["argv_when_set"]["obtain"] = [arg for arg in data["argv_when_set"]["obtain"] if arg not in bound]
    if change == "the seal in the mode's own arguments":
        data["argv_by_profile"]["bearer"] += bound
    with pytest.raises(profile.ProfileError) as refused:
        profile.validate(data, "web", "confirm")
    assert str(refused.value) == profile.CONFIRM_UNBOUND
