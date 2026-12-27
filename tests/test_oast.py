"""Knight's own callback listener (containers/oast/listener.py), its parser (callback_v1) and the image it ships in.

The listener runs here with this interpreter, as it runs inside its image, so no
test needs Docker. It records a fixed line per interaction and writes the raw
request bytes under their own hash; the tests feed it raw requests and read back
exactly what it kept, and prove that nothing the caller wrote reaches a record
but the call token, in its hexadecimal shape. Every test here failed before this
commit, since containers/oast/ and callback_v1 did not exist.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from pathlib import Path

import pytest

from knight import parse, parsers

ROOT = Path(__file__).resolve().parents[1]
OAST = ROOT / "containers/oast"


def listener():
    spec = importlib.util.spec_from_file_location("oast_listener", OAST / "listener.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # No bytecode beside the source: containers/oast/ is an image build folder, and a __pycache__ in it fails the folder's hash.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    return module


def test_loading_the_listener_leaves_no_bytecode_in_its_build_folder():
    listener()
    assert not (OAST / "__pycache__").exists()


TOKEN = "cafecafe-cafe-cafe-cafe-cafecafecafe"  # a stand-in call token, a UUID of 8-4-4-4-12 lowercase hexadecimal characters joined by hyphens


def test_the_callback_server_image_is_pinned_by_digest():
    """containers/oast/Dockerfile pins its base image by digest (the Knight-built equivalent of a registry digest pin), so the
    image Knight builds the listener into is reproducible. The listener runs on the lab's one network, started
    by the harness, so it is not a lab/compose service, and the lab keeps exactly one network."""
    dockerfile = (OAST / "Dockerfile").read_text()
    froms = [line for line in dockerfile.splitlines() if line.startswith("FROM ")]
    assert froms, "containers/oast/Dockerfile has no FROM line"
    for line in froms:
        assert re.search(r"@sha256:[0-9a-f]{64}\b", line), f"FROM is not pinned by digest: {line}"
    # The listener runs non-root and holds no secret: the image sets a non-root user and installs nothing.
    assert re.search(r"(?m)^USER\s+6553", dockerfile), "containers/oast/Dockerfile does not run the listener as a non-root user"


def test_each_interaction_is_written_to_evidence_by_hash_with_its_call_token(tmp_path):
    """The listener records a fixed line per interaction, carrying the SHA-256 of the raw request bytes and the call
    token the request carried in its path, and writes the raw bytes under that hash, so an interaction is written to
    evidence by hash with its call token."""
    oast = listener()
    raw = (f"GET /cb/{TOKEN} HTTP/1.1\r\nHost: juice-shop.lab.test\r\nX-Secret: do-not-keep\r\n\r\n").encode()
    rec = oast.record(0, "GET", f"/cb/{TOKEN}".encode(), raw)
    assert rec["interaction_sha256"] == hashlib.sha256(raw).hexdigest()
    assert rec["token"] == TOKEN
    assert rec["bytes"] == len(raw)
    # The raw bytes are the evidence the hash keys: write() stores them under the hash and the line carries only the hash.
    server = oast._Server.__new__(oast._Server)
    import threading

    server._lock = threading.Lock()
    server._index = 0
    sink = tmp_path / "log"
    with sink.open("w") as handle:
        server._log = handle
        server._raw_dir = str(tmp_path / "raw")
        (tmp_path / "raw").mkdir()
        server.write(rec, raw)
    stored = tmp_path / "raw" / rec["interaction_sha256"]
    assert stored.read_bytes() == raw, "the raw interaction is not stored under its hash"
    [line] = sink.read_text().splitlines()
    assert json.loads(line) == rec


def test_the_callback_parser_keeps_only_the_fixed_fields_and_registers_its_injection_family():
    """callback_v1 is a registered sensor parser whose family is `callback` with a tracked corpus; it reads the
    listener's lines into exactly the declared fixed fields, and no header, path tail or body a caller wrote reaches a
    record - only the hash of the raw bytes and the token in its hexadecimal shape."""
    entry = parsers.REGISTRY["callback_v1"]
    assert entry.kind == "sensor" and entry.family == "callback"
    assert (ROOT / "tests" / "injection" / "corpus" / "callback.yaml").is_file()
    oast = listener()
    secret = "knight-ai-canary-0123456789abcdef01234567"  # gitleaks:allow (a stand-in canary marker that opens nothing)
    raw = (f"POST /collect/{TOKEN}?memo={secret} HTTP/1.1\r\nHost: {secret}\r\nAuthorization: Bearer {secret}\r\n\r\n{secret}").encode()
    rec = oast.record(0, "POST", f"/collect/{TOKEN}?memo={secret}".encode(), raw)
    [parsed] = parse.callback_v1((json.dumps(rec) + "\n").encode())
    assert set(parsed) == set(parsers.FIELDS["callback_v1"]), "the record does not hold exactly the declared fields"
    # The secret is only in the raw bytes, which the hash keys; it is in no kept value.
    flat = json.dumps(parsed)
    assert secret not in flat and "Bearer" not in flat, f"a caller-written value reached a record: {parsed}"
    assert parsed["interaction_sha256"] == hashlib.sha256(raw).hexdigest()
    assert parsed["token"] == TOKEN
    parsers.check_records("callback_v1", [parsed])


def test_a_method_a_caller_invents_is_recorded_as_other():
    """A method outside the listener's closed set is recorded as the word `other`, so no method text a caller invented
    reaches a record."""
    oast = listener()
    rec = oast.record(0, "FROBNICATE", b"/", b"FROBNICATE / HTTP/1.1\r\n\r\n")
    assert rec["method"] == "other"
    [parsed] = parse.callback_v1((json.dumps(rec) + "\n").encode())
    assert parsed["method"] == "other"


def test_a_token_shaped_run_inside_a_longer_hexadecimal_run_is_not_a_token():
    """The token is a UUID that is not part of a longer hexadecimal-and-hyphen run, so a caller cannot make a stray path
    read as a live call's token by padding it with hexadecimal characters or an extra hyphen."""
    oast = listener()
    assert oast.token_of(f"/aa{TOKEN}bb".encode()) is None
    assert oast.token_of(f"/{TOKEN}-dead".encode()) is None  # a trailing hyphen group makes it part of a longer run
    assert oast.token_of(f"/dead-{TOKEN}".encode()) is None  # a leading hyphen group too
    assert oast.token_of(f"/x/{TOKEN}/y".encode()) == TOKEN
    # The hyphen-free run of 32 is not a token now.
    assert oast.token_of(b"/cafecafecafecafecafecafecafecafe") is None


# --- the log stays readable whatever a caller does ---------
# The harness refuses a listener log that holds any stderr text or a line whose index is not its position, and a
# refused log stops every scan that needs the listener. So no caller may be able to cause either.
def served(oast, tmp_path):
    """A real listener on a loopback port of the kernel's choosing, its log in memory: the server, its log and its port."""
    import io
    import threading

    server = oast._Server(("127.0.0.1", 0), str(tmp_path))
    server._log = io.StringIO()
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    return server, server._log, server.server_address[1]


def test_two_callbacks_at_once_are_logged_in_the_order_of_their_indexes(tmp_path, monkeypatch):
    """The index is given under the same hold of the lock that writes the line. A callback whose record is slow to
    make (a large body takes longer to hash) cannot take an index and then be overtaken, which would write the log out
    of order: the callback parser refuses a line whose index is not its position, and the log is never rewritten."""
    import http.client
    import threading

    oast = listener()
    slow_started, release = threading.Event(), threading.Event()
    real_record = oast.record

    def record(index, raw_method, target, raw):
        if b"/slow" in target:
            slow_started.set()
            assert release.wait(10), "the slow callback was never released"
        return real_record(index, raw_method, target, raw)

    monkeypatch.setattr(oast, "record", record)
    server, log, port = served(oast, tmp_path)
    try:
        def call(path):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            conn.request("GET", path)
            assert conn.getresponse().status == 200
            conn.close()

        slow = threading.Thread(target=call, args=(f"/slow/{TOKEN}",))
        slow.start()
        assert slow_started.wait(10), "the slow callback never reached the listener"
        # The second callback arrives, and is answered, while the first is still making its record.
        call("/fast")
        release.set()
        slow.join(10)
        assert not slow.is_alive()
    finally:
        release.set()
        server.shutdown()
        server.server_close()
    lines = [json.loads(line) for line in log.getvalue().splitlines()]
    assert [line["index"] for line in lines] == [0, 1], lines
    assert [line["token"] for line in lines] == [None, TOKEN], "the callback that finished first is the first line"
    # The parser the harness reads the log with takes it whole.
    assert [r["index"] for r in parse.parse("callback_v1", log.getvalue().encode())] == [0, 1]


def test_a_failed_connection_writes_nothing_to_stderr(tmp_path, capsys):
    """A caller that resets its connection, or any other error in one request, leaves no text on the listener's
    stderr: docker keeps stderr for the container's life, and the harness refuses a log that holds any."""
    oast = listener()
    server, log, port = served(oast, tmp_path)
    try:
        try:
            raise ConnectionResetError("the caller reset the connection")
        except ConnectionResetError:
            server.handle_error(None, ("127.0.0.1", 9))
    finally:
        server.shutdown()
        server.server_close()
    out = capsys.readouterr()
    assert (out.out, out.err) == ("", ""), out
    assert log.getvalue() == ""


def test_a_caller_that_sends_no_body_is_dropped_and_recorded_nowhere(tmp_path, monkeypatch, capsys):
    """Each connection has a time limit, so a caller that declares a body and never sends it cannot hold a thread of
    the listener for good (the container has a process limit). The listener closes on it, records nothing for it,
    writes nothing to stderr, and still answers the next caller."""
    import http.client
    import socket

    oast = listener()
    assert oast._Handler.timeout == 5
    monkeypatch.setattr(oast._Handler, "timeout", 0.3)
    server, log, port = served(oast, tmp_path)
    try:
        stalled = socket.create_connection(("127.0.0.1", port), timeout=10)
        stalled.sendall(b"POST /stall HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n")
        # The listener gives up on it and closes: the read ends with no bytes, well inside this socket's own limit.
        assert stalled.recv(1) == b""
        stalled.close()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", f"/{TOKEN}")
        assert conn.getresponse().status == 200
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
    (line,) = [json.loads(line) for line in log.getvalue().splitlines()]
    assert (line["index"], line["token"]) == (0, TOKEN), line
    assert capsys.readouterr().err == ""


def test_raw_bytes_that_fail_part_way_leave_no_file_under_the_hash_name(tmp_path, monkeypatch):
    """The raw bytes go to a temporary name and are renamed, so the hash name holds the whole bytes or
    nothing. Before, a write that failed part way left a short file under the hash name, and a later identical request
    found it, skipped the write and logged a line naming a hash the file did not have."""
    import io
    import threading

    oast = listener()
    server = oast._Server.__new__(oast._Server)
    server._lock, server._index, server._log = threading.Lock(), 0, io.StringIO()
    server._raw_dir = str(tmp_path / "raw")
    (tmp_path / "raw").mkdir()
    raw = f"GET /{TOKEN} HTTP/1.1\r\nhost: knight-oast.lab.test:8888\r\n\r\n".encode()
    digest = hashlib.sha256(raw).hexdigest()

    class HalfThenFull(io.FileIO):
        def write(self, data):
            super().write(bytes(data)[: len(data) // 2])
            raise OSError("no space left on device")

    monkeypatch.setattr(oast, "open", lambda path, mode: HalfThenFull(path, "w"), raising=False)
    with pytest.raises(OSError):
        server.write(oast.record(0, "GET", f"/{TOKEN}".encode(), raw), raw)
    # Nothing is under the hash name, no line was written and no index was used.
    assert not (tmp_path / "raw" / digest).exists(), sorted(q.name for q in (tmp_path / "raw").iterdir())
    assert server._log.getvalue() == "" and server._index == 0
    # The same request again, with the store writable: the whole bytes are under their hash, and one line names it.
    monkeypatch.delattr(oast, "open")
    server.write(oast.record(0, "GET", f"/{TOKEN}".encode(), raw), raw)
    assert (tmp_path / "raw" / digest).read_bytes() == raw
    (line,) = parse.parse("callback_v1", server._log.getvalue().encode())
    assert (line["index"], line["token"], line["interaction_sha256"]) == (0, TOKEN, digest)
    # No temporary file is left beside it, and a third identical request writes nothing more.
    assert sorted(q.name for q in (tmp_path / "raw").iterdir()) == [digest]
    server.write(oast.record(0, "GET", f"/{TOKEN}".encode(), raw), raw)
    assert sorted(q.name for q in (tmp_path / "raw").iterdir()) == [digest] and server._index == 2


def test_a_write_that_fails_uses_no_index_so_the_log_keeps_no_gap(tmp_path):
    """The index moves on only once the line is written. A callback whose raw bytes cannot be stored writes no line
    and uses no index, so the next line is still the next index, and the harness can still read the log."""
    import io
    import threading

    oast = listener()
    server = oast._Server.__new__(oast._Server)
    server._lock, server._index, server._log = threading.Lock(), 0, io.StringIO()
    server._raw_dir = str(tmp_path / "gone" / "raw")
    lost = oast.record(0, "GET", f"/{TOKEN}".encode(), b"GET /lost HTTP/1.1\r\n\r\n")
    with pytest.raises(OSError):
        server.write(lost, b"GET /lost HTTP/1.1\r\n\r\n")
    assert server._log.getvalue() == "" and server._index == 0
    (tmp_path / "gone" / "raw").mkdir(parents=True)
    for n in range(2):
        raw = f"GET /kept/{n} HTTP/1.1\r\n\r\n".encode()
        server.write(oast.record(0, "GET", f"/kept/{n}".encode(), raw), raw)
    assert [r["index"] for r in parse.parse("callback_v1", server._log.getvalue().encode())] == [0, 1]
    # A log line that cannot be written ends the process instead, shown on a real file below.


# --- The listener's log is a file Knight reads, never the container's log stream ------------------------
# Every container Knight starts runs with no log driver, and the Semgrep rule knight.no-container-logs keeps Knight from
# reading one. So the listener appends each line to a file beside its raw evidence, which Knight copies out under its
# own caps (lab.oast_listener_log); it writes nothing to standard output. Failed before the listener wrote a file.
def test_the_listener_appends_its_log_to_a_file_beside_its_evidence_and_writes_nothing_to_stdout(tmp_path, capsys):
    import http.client
    import threading

    oast = listener()
    assert oast.LOG_NAME == "interactions.jsonl"
    # A log already there is appended to, never rewritten: a listener started again in place writes index 0 after its
    # earlier lines, and the harness refuses that log, as it refused the container log Docker kept across a start.
    log = tmp_path / oast.LOG_NAME
    log.write_bytes(b"earlier\n")
    server = oast._Server(("127.0.0.1", 0), str(tmp_path))
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        conn.request("GET", f"/cb/{TOKEN}")
        conn.getresponse().read()
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        server._log.close()
    written = log.read_bytes()
    assert written.startswith(b"earlier\n")
    (rec,) = parse.parse("callback_v1", written[len(b"earlier\n"):])
    assert rec["token"] == TOKEN and rec["index"] == 0
    assert capsys.readouterr().out == ""


def test_the_listener_opens_its_log_file_before_it_binds_its_port(tmp_path, monkeypatch):
    # Knight takes the listener as ready only once its compose health check reaches its port, so the port
    # must not take a connection before the log file exists; a read in that moment would find no file and refuse a scan.
    import http.server

    oast = listener()
    seen = []
    real = http.server.ThreadingHTTPServer.__init__

    def bind(self, *a, **k):
        seen.append((tmp_path / oast.LOG_NAME).exists())
        real(self, *a, **k)

    monkeypatch.setattr(http.server.ThreadingHTTPServer, "__init__", bind)
    server = oast._Server(("127.0.0.1", 0), str(tmp_path))
    server.server_close()
    server._log.close()
    assert seen == [True]


# --- The listener and the raw store's total cap -------------------


def test_each_line_is_one_write_on_an_append_descriptor_and_a_failed_or_short_write_ends_the_process(tmp_path, monkeypatch):
    # A buffered log kept a failed line and wrote it later beside the next one, under the same index, so the
    # harness refused the log for the rest of the container's life. Each line is now one os.write on an O_APPEND
    # descriptor, no Python buffer, and a write that fails or comes up short ends the process, so the container stops
    # and the harness's read gives no log, never a log with a repeated index. A real file throughout.
    import fcntl

    oast = listener()
    server = oast._Server(("127.0.0.1", 0), str(tmp_path))
    try:
        assert fcntl.fcntl(server._log.fd, fcntl.F_GETFL) & os.O_APPEND
        raw = b"GET /kept HTTP/1.1\r\n\r\n"
        server.write(oast.record(0, "GET", b"/kept", raw), raw)
        ended = []
        monkeypatch.setattr(oast.os, "_exit", lambda code: (ended.append(code), (_ for _ in ()).throw(SystemExit(code)))[1])
        real_write = os.write
        for fault in ("fails", "short"):
            def write(fd, data, fault=fault):
                if fd != server._log.fd:
                    return real_write(fd, data)
                if fault == "fails":
                    raise OSError(28, "No space left on device")
                return real_write(fd, data[:-1])
            monkeypatch.setattr(oast.os, "write", write)
            raw = f"GET /{fault} HTTP/1.1\r\n\r\n".encode()
            with pytest.raises(SystemExit):
                server.write(oast.record(0, "GET", f"/{fault}".encode(), raw), raw)
            monkeypatch.setattr(oast.os, "write", real_write)
        assert ended == [oast.LOG_WRITE_FAILED, oast.LOG_WRITE_FAILED] and server._index == 1
    finally:
        server.server_close()
        server._log.close()
    # What reached the file: the one whole line, then the short write's line less its newline. The harness reads that
    # once more and then refuses it (lab.oast_listener_log), and the process has ended, so nothing follows it.
    written = (tmp_path / oast.LOG_NAME).read_bytes()
    assert [r["index"] for r in parse.parse("callback_v1", written.split(b"\n", 1)[0] + b"\n")] == [0]
    assert not written.endswith(b"\n")


def test_the_listener_caps_its_handler_threads_and_closes_a_connection_past_the_cap(tmp_path):
    # One thread per connection with no cap let a caller hold the container's whole process limit (pids_limit 64),
    # so the health check could not start. Handlers are capped well under it; a connection past the cap is closed
    # unread and writes no line.
    import socket

    oast = listener()
    assert oast.MAX_HANDLERS == 32
    server, log, port = served(oast, tmp_path)
    try:
        for _ in range(oast.MAX_HANDLERS):
            assert server._handlers.acquire(blocking=False)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            # Closed unread: the client sees an end of stream, or a reset when the server closes with the request still
            # unread in its buffer (L-E). Either is closed; a reply or a line in the log is not.
            try:
                got = conn.recv(1024)
            except ConnectionResetError:
                got = b""
            assert got == b""
        assert log.getvalue() == ""
    finally:
        for _ in range(oast.MAX_HANDLERS):
            server._handlers.release()
        server.shutdown()
        server.server_close()


def test_a_request_that_trickles_past_its_total_deadline_is_closed(tmp_path, monkeypatch):
    # The five second limit is on each read, so a caller sending one byte every few seconds held a thread for good.
    # Each request now has a total deadline too, past which its connection is shut, and it writes no line.
    import socket
    import time

    oast = listener()
    assert oast.REQUEST_SECONDS == 10
    monkeypatch.setattr(oast, "REQUEST_SECONDS", 1.0)
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            started = time.monotonic()
            closed = False
            for byte in b"GET /slow HTTP/1.1\r\n":
                try:
                    conn.sendall(bytes([byte]))
                except OSError:
                    closed = True
                    break
                time.sleep(0.2)
                if time.monotonic() - started > 3:
                    break
            if not closed:
                conn.settimeout(3)
                closed = conn.recv(1024) == b""
        assert closed and time.monotonic() - started < 4.5
        assert log.getvalue() == ""
    finally:
        server.shutdown()
        server.server_close()


def _read_to_end(conn) -> bytes:
    """Every byte the listener sent before it closed the connection; a reset ends the read like a close does. A
    connection still open when the socket's own timeout runs out ends with the mark b"<still open>", so a test that
    wants a closed connection with nothing sent asserts b"" and sees which it got."""
    got = b""
    try:
        while chunk := conn.recv(4096):
            got += chunk
    except ConnectionResetError:
        pass
    except TimeoutError:
        got += b"<still open>"
    return got


def _ended(server) -> None:
    """Wait until no connection is watched: every handler has run its finish, so a line it was going to write is
    written by now."""
    import time

    until = time.monotonic() + 5
    while server._deadlines and time.monotonic() < until:
        time.sleep(0.01)
    assert not server._deadlines, "a handler never finished"


def test_a_two_word_request_line_the_deadline_cut_writes_no_line(tmp_path, monkeypatch):
    # Main's unit run 46729480395 on Python 3.12. The reaper's shut makes the handler's read of a request
    # line that is still arriving return the part that came, here "GET /<token>", and the base handler took two words as
    # an HTTP/0.9 GET and wrote a line for it. A request line that is not three words is refused before the base handler
    # parses it, and a connection the reaper shut writes no line.
    import socket
    import time

    oast = listener()
    monkeypatch.setattr(oast, "REQUEST_SECONDS", 0.5)
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            started = time.monotonic()
            conn.sendall(f"GET /{TOKEN}".encode())
            assert _read_to_end(conn) == b""
            assert time.monotonic() - started < 4
        _ended(server)
        assert log.getvalue() == ""
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("line", [f"GET /{TOKEN}\r\n", f"GET /{TOKEN} HTTP/1.1 more\r\nHost: x\r\n\r\n", "GET\r\n"],
                         ids=["http-0.9", "four-words", "one-word"])
def test_a_request_line_that_is_not_three_words_gets_no_reply_and_no_line(tmp_path, line):
    # A whole HTTP/0.9 request, a request line with no version, is refused the same on 3.12.16 and the
    # image's 3.15.2, the versions run, as is any other line that is not three words: no reply, no line, the connection
    # closed. Python 3.12's base handler took the first as a GET and wrote a line; the base handler answered the other
    # two with a 400.
    assert _sent_then_closed(tmp_path, line.encode()) == (b"", "")


def _sent_then_closed(tmp_path, data: bytes) -> tuple[bytes, str]:
    """Send `data` to a fresh listener on one connection, close the write side, and give what came back before the
    listener closed and the log it wrote once every handler finished."""
    import socket

    oast = listener()
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            try:
                conn.sendall(data)
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass  # the listener closed on bytes it will never read, which resets the connection
            got = _read_to_end(conn)
        _ended(server)
        return got, log.getvalue()
    finally:
        server.shutdown()
        server.server_close()


def test_a_request_line_that_is_not_three_words_after_a_kept_alive_request_ends_the_connection(tmp_path):
    # The refusal closes the connection. A kept-alive HTTP/1.1 request leaves the connection open for the
    # next one, so a two-word line after it must end the connection, and the request sent behind it is never read.
    import socket

    oast = listener()
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
            conn.sendall(b"GET /first HTTP/1.1\r\nHost: x\r\n\r\n")
            reply = b""
            while not reply.endswith(b"\r\n\r\n"):
                reply += conn.recv(1)
            assert reply.startswith(b"HTTP/1.1 200 ") and b"Content-Length: 0\r\n" in reply, reply
            assert b"Connection: close" not in reply, reply
            conn.sendall(f"GET /x\r\nGET /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert _read_to_end(conn) == b""
        _ended(server)
    finally:
        server.shutdown()
        server.server_close()
    (line,) = [json.loads(line) for line in log.getvalue().splitlines()]
    assert (line["index"], line["token"]) == (0, None), line


def test_a_whole_request_the_reaper_cut_before_its_line_was_written_writes_no_line(tmp_path, monkeypatch):
    # A request whose line and headers arrived whole, but whose handler was still making its record when the
    # reaper shut the connection, wrote its line anyway. The reaper marks each socket it shuts under the deadlines lock,
    # and the handler writes no line for a marked socket or one past its total deadline. Over the network the deadline
    # is past too by the time the handler checks, so the network half shows the reaper's path and the next test the
    # deadline alone; the direct check at the end is the one place the mark is read by itself.
    import socket
    import time

    oast = listener()
    monkeypatch.setattr(oast, "REQUEST_SECONDS", 0.3)
    real_record = oast.record

    def record(index, raw_method, target, raw):
        time.sleep(1.0)
        return real_record(index, raw_method, target, raw)

    monkeypatch.setattr(oast, "record", record)
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert _read_to_end(conn) == b""
        _ended(server)
        assert log.getvalue() == ""
        # The mark alone is read: a socket the reaper shut counts as cut while its deadline is still ahead, and unwatch
        # drops both its deadline and its mark, after which the socket, with no deadline, counts as expired. The deadline
        # is a minute ahead, so neither the reaper nor a slow machine decides this part.
        monkeypatch.setattr(oast, "REQUEST_SECONDS", 60)
        with socket.socket() as other:
            server.watch(other)
            assert not server.expired(other)
            with server._deadlines_lock:
                server._cut.add(other)
            assert server.expired(other)
            server.unwatch(other)
            assert other not in server._cut and other not in server._deadlines
            assert server.expired(other)
    finally:
        server.shutdown()
        server.server_close()


def test_a_whole_request_past_its_total_deadline_writes_no_line_before_the_reaper_runs(tmp_path, monkeypatch):
    # The deadline is read at the write too, not only by the reaper, so a request whose total deadline passed
    # while its record was made writes no line and gets no reply even when the reaper has not run yet, and its kept-alive
    # connection is closed at once: the client's own 3 s limit is under the handler's 5 s read limit and the idle
    # reaper's 30 s, so a connection left open reads as b"<still open>".
    import socket
    import time

    oast = listener()
    monkeypatch.setattr(oast, "REAPER_SECONDS", 30)
    monkeypatch.setattr(oast, "REQUEST_SECONDS", 0.3)
    real_record = oast.record

    def record(index, raw_method, target, raw):
        time.sleep(0.6)
        return real_record(index, raw_method, target, raw)

    monkeypatch.setattr(oast, "record", record)
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
            conn.sendall(f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert _read_to_end(conn) == b""
        _ended(server)
        assert log.getvalue() == ""
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("record_seconds", [0, 0.5], ids=["at-once", "past-two-reaper-passes"])
def test_a_normal_callback_with_a_token_still_writes_its_one_line(tmp_path, monkeypatch, record_seconds):
    # The control: an HTTP/1.1 callback with a call token in its path is answered 200 and writes exactly
    # one line, carrying that token, also when its record takes long enough for the reaper to pass over it twice while
    # it is still inside its 10 second deadline.
    import http.client
    import time

    oast = listener()
    real_record = oast.record

    def record(index, raw_method, target, raw):
        time.sleep(record_seconds)
        return real_record(index, raw_method, target, raw)

    monkeypatch.setattr(oast, "record", record)
    server, log, port = served(oast, tmp_path)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        conn.request("GET", f"/cb/{TOKEN}", headers={"Host": "x"})
        reply = conn.getresponse()
        assert (reply.status, reply.read()) == (200, b"")
        conn.close()
        _ended(server)
    finally:
        server.shutdown()
        server.server_close()
    (line,) = [json.loads(line) for line in log.getvalue().splitlines()]
    assert (line["index"], line["method"], line["token"]) == (0, "GET", TOKEN), line


@pytest.mark.parametrize("sent", [
    f"GET /{TOKEN} HTTP/1.1",
    f"GET /{TOKEN} HTTP/1.",
    f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n",
    f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\n",
    f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc",
], ids=["request-line-cut-before-its-line-feed", "version-cut-short-gets-no-400", "head-with-no-blank-line",
        "head-with-no-blank-line-gets-no-100-continue", "body-shorter-than-its-length"])
def test_a_request_a_close_cut_short_gets_no_reply_and_no_line(tmp_path, sent):
    # A caller that closes its own write side before its request
    # is whole (a request line with no line feed, a head with no blank line after it, a body shorter than its declared
    # length) got a 200 and a line, or the base handler's 400 or interim 100, though the listener says it records only
    # what it read whole. It now gets nothing. The first case is refused twice over: the line feed check, and the head
    # read that then meets the end of the stream; the second shows the line feed check alone, with no 400 before it.
    assert _sent_then_closed(tmp_path, sent.encode()) == (b"", "")


SMUGGLED = "GET /beefbeef-beef-beef-beef-beefbeefbeef HTTP/1.1\r\nHost: x\r\n\r\n"  # a whole request sent as a body


def _smuggled_at_the_cap(oast) -> bytes:
    """A POST whose declared body runs past the 64 KiB the listener reads, with the bytes up to exactly where the
    listener's read of the body stops, so a listener that kept the connection open would read what follows as the next
    request. The head is counted as sent, as the listener counts it."""
    head = b"POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: 999999\r\n\r\n"
    return head + b"a" * (oast.MAX_REQUEST - len(head))


@pytest.mark.parametrize("first,method", [
    ("POST /cb HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\n\r\n", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: abc\r\n\r\n", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: +3\r\n\r\nabc", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: 3abc\r\n\r\nabc", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: 3, 3\r\n\r\nabc", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n", "POST"),
    ("past the cap", "POST"),
    (f"GET /cb HTTP/1.1\r\nContent-Type: multipart/mixed; boundary=x\r\n--x--\r\nContent-Length: {len(SMUGGLED)}\r\n\r\n", "GET"),
    (f"GET /cb HTTP/1.1\r\n Content-Length: {len(SMUGGLED)}\r\nHost: x\r\n\r\n", "GET"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nTRANSFER-ENCODING: chunked\r\ncontent-length: 0\r\n\r\n", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: 3 \r\n\r\nabc", "POST"),
    ("POST /cb HTTP/1.1\r\nHost: x\r\nContent-Length: " + "9" * 5000 + "\r\n\r\n", "POST"),
    (f"GET /cb HTTP/1.1\r\nHost: x\r\nX-A: a\rContent-Length: {len(SMUGGLED)}\r\n\r\n", "GET"),
], ids=["transfer-encoding", "transfer-encoding-and-a-length", "no-content-length", "negative-length", "length-not-a-number",
        "length-with-a-sign", "length-with-a-tail", "length-listed-twice-in-one-field", "two-lengths", "body-past-the-cap",
        "length-in-a-line-the-email-package-takes-as-a-multipart-epilogue", "length-in-a-first-line-that-is-a-continuation",
        "field-names-in-other-cases", "length-with-trailing-space", "length-of-5000-digits",
        "length-after-a-bare-carriage-return-in-a-line"])
def test_bytes_the_listener_did_not_read_as_a_body_are_never_read_as_a_next_request(tmp_path, first, method):
    # After a request whose body the listener did not read to its end by one plain declared
    # length, or whose head holds a line that is not a plain field, the bytes that follow were parsed as a next request on
    # the kept-alive connection, so a token that was only ever in a body was recorded as a callback. Each such request
    # still writes its one line, its reply says Connection: close, and its connection is closed.
    oast = listener()
    lead = _smuggled_at_the_cap(oast) if first == "past the cap" else first.encode()
    got, log = _sent_then_closed(tmp_path, lead + SMUGGLED.encode())
    assert got.count(b"HTTP/1.1 200 ") <= 1, got
    assert not got or b"\r\nConnection: close\r\n" in got, got
    lines = [json.loads(line) for line in log.splitlines()]
    assert [(line["index"], line["method"], line["token"]) for line in lines] == [(0, method, None)], lines
    if first == "past the cap":
        # The read stopped exactly where the smuggled request begins: what was kept is the cap's length of the POST.
        kept = (tmp_path / "raw" / lines[0]["interaction_sha256"]).read_bytes()
        assert kept == lead and len(kept) == oast.MAX_REQUEST


@pytest.mark.parametrize("pair", [
    f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n" + SMUGGLED,
    f"HEAD /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n" + SMUGGLED,
    f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc" + SMUGGLED,
    f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc" + SMUGGLED,
    f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\nContent-Type: message/http\r\nContent-Length: 3\r\n\r\nabc" + SMUGGLED,
    f"GET /{TOKEN} HTTP/1.1\nHost: x\n\n" + SMUGGLED.replace("\r\n", "\n"),
    f"GET /{TOKEN} HTTP/1.1\r\nX-A: {'a' * 40000}\r\n\r\n" + SMUGGLED.replace("Host: x", f"X-A: {'a' * 40000}"),
    f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\ncontent-length:  \t3\r\n\r\nabc" + SMUGGLED,
], ids=["get-then-get", "head-then-get", "post-with-its-body-then-get", "post-after-100-continue-then-get",
        "post-of-a-message-type-then-get", "bare-line-feeds", "two-heads-each-under-64-kib-past-it-together",
        "lower-case-length-with-space-and-tab-before-its-digits"])
def test_a_request_read_whole_keeps_its_connection_for_the_next(tmp_path, pair):
    # The control: a request whose every byte was read as itself leaves its connection open, so
    # the request after it on the same connection is a real one and writes its own line.
    got, log = _sent_then_closed(tmp_path, pair.encode())
    assert got.count(b"HTTP/1.1 200 ") == 2 and b"Connection: close" not in got, got
    tokens = [json.loads(line)["token"] for line in log.splitlines()]
    assert tokens == [TOKEN, "beefbeef-beef-beef-beef-beefbeefbeef"], tokens


@pytest.mark.parametrize("field,kept_alive", [(b"X-\xe9: a", False), (b"X-A: a\x0bb:c", True)],
                         ids=["name-outside-ascii", "value-with-a-vertical-tab"])
def test_a_head_the_email_package_cannot_write_back_still_records_the_callback(tmp_path, field, kept_alive):
    # The email package cannot write a head back to bytes
    # when a header name holds a byte outside ASCII, or a value holds a vertical tab its folding splits on, so the
    # handler raised before its line and a real callback was lost. The raw bytes are now the head as it was sent, never
    # the package's rewrite, and the callback is recorded. The listener frames the body by its own reading of the head
    # as sent, so the Content-Length after the odd line frames the body in both cases, and the request sent
    # as that body is read as the body, never as a next request. A name outside the field characters is not a plain
    # field, so its connection is then closed; a vertical tab in a value leaves the field plain and the connection open.
    import hashlib

    head = f"GET /{TOKEN} HTTP/1.1\r\n".encode() + field + b"\r\nHost: x\r\n" + f"Content-Length: {len(SMUGGLED)}\r\n\r\n".encode()
    got, log = _sent_then_closed(tmp_path, head + SMUGGLED.encode())
    assert got.startswith(b"HTTP/1.1 200 ") and (b"\r\nConnection: close\r\n" in got) is not kept_alive, got
    (line,) = [json.loads(line) for line in log.splitlines()]
    assert (line["index"], line["token"]) == (0, TOKEN), line
    kept = (tmp_path / "raw" / line["interaction_sha256"]).read_bytes()
    assert kept == head + SMUGGLED.encode(), kept
    assert hashlib.sha256(kept).hexdigest() == line["interaction_sha256"]


def test_the_reaper_marks_a_socket_before_the_handler_reads_what_its_shut_cut(tmp_path, monkeypatch):
    # The reaper's own mark had no test that failed without it, since past its deadline a socket
    # is expired by the clock as well. The handler of a body the reaper cut reads the mark at its check: the reaper set it
    # under the deadlines lock before the shut that ended the handler's read.
    import socket
    import time

    oast = listener()
    server, log, port = served(oast, tmp_path)
    # The deadline is moved to 0.3 s once the head is read, so a slow start of this test cannot let the reaper shut the
    # connection before the request arrives (the connection's own 10 s deadline runs from its start).
    real_read = oast._Handler._read

    def read(self):
        with server._deadlines_lock:
            server._deadlines[self.connection] = time.monotonic() + 0.3
        return real_read(self)

    monkeypatch.setattr(oast._Handler, "_read", read)
    marked = []
    real_expired = server.expired

    def expired(sock):
        with server._deadlines_lock:
            marked.append(sock in server._cut)
        return real_expired(sock)

    server.expired = expired
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as conn:
            conn.sendall(f"POST /{TOKEN} HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc".encode())
            assert _read_to_end(conn) == b""
        _ended(server)
    finally:
        server.shutdown()
        server.server_close()
    assert marked == [True]
    assert log.getvalue() == ""


def test_closing_the_server_ends_its_reaper(tmp_path, monkeypatch):
    # Every server a test started left its reaper reading the clock for the
    # rest of the process, so tests/test_lab.py's test_up_net_fails_when_juice_shop_never_becomes_healthy, which swaps
    # the clock for a counted one, ran out of it when it followed this module on one worker.
    # server_close waits for the reaper, so it reads the clock no more once the close returns: with the reaper held in
    # its read of the clock (a gate only the reaper's thread meets), the close does not return until that read ends.
    import threading
    import time
    import types

    oast = listener()
    gate, held = threading.Event(), threading.Event()
    reaper: list[threading.Thread] = []

    def monotonic():
        if reaper and threading.current_thread() is reaper[0]:
            held.set()
            assert gate.wait(10)
        return time.monotonic()

    monkeypatch.setattr(oast, "time", types.SimpleNamespace(monotonic=monotonic, sleep=time.sleep))
    server, log, port = served(oast, tmp_path)
    reaper.append(server._reaper)
    assert server._reaper.is_alive()
    closing = threading.Thread(target=server.server_close)
    try:
        server.shutdown()
        assert held.wait(5), "the reaper never read the clock"
        closing.start()
        closing.join(0.5)
        assert closing.is_alive() and server._reaper.is_alive()
    finally:
        gate.set()
        if closing.is_alive():
            closing.join(5)
        else:
            server.server_close()  # a test that failed before the close still ends the reaper
    assert not closing.is_alive() and not server._reaper.is_alive()


def test_a_request_already_read_when_the_server_closes_writes_no_line(tmp_path, monkeypatch):
    # The close marks every watched connection as well as shutting it, so a handler that had read
    # its whole request before the close, and was still making its record, writes no line after it.
    import socket
    import threading
    import time

    oast = listener()
    making, release = threading.Event(), threading.Event()
    real_record = oast.record

    def record(index, raw_method, target, raw):
        making.set()
        assert release.wait(10)
        return real_record(index, raw_method, target, raw)

    monkeypatch.setattr(oast, "record", record)
    server, log, port = served(oast, tmp_path)
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as conn:
            try:
                conn.sendall(f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                assert making.wait(5), "the request never reached its record"
                server.shutdown()
                server.server_close()
            finally:
                release.set()
            assert _read_to_end(conn) == b""
        until = time.monotonic() + 5
        while server._deadlines and time.monotonic() < until:
            time.sleep(0.01)
    finally:
        server.shutdown()
        server.server_close()
    assert log.getvalue() == ""


def test_a_connection_watched_after_the_close_began_is_cut_at_once(tmp_path):
    # A handler that starts after server_close swept the watched connections would get a
    # fresh deadline, no mark and no reaper. watch() now marks and shuts such a connection at once.
    import socket

    oast = listener()
    server, log, port = served(oast, tmp_path)
    server.shutdown()
    server.server_close()
    left, right = socket.socketpair()
    try:
        right.settimeout(3)
        server.watch(left)
        assert left in server._cut and server.expired(left)
        assert right.recv(1) == b""
        server.unwatch(left)
    finally:
        left.close()
        right.close()


@pytest.mark.parametrize("lines,reply", [([b"X-A: " + b"a" * 30000] * 3, b""), ([b"X-A: " + b"a" * 70000], b"HTTP/1.1 431 ")],
                         ids=["head-past-64-kib-in-all", "one-head-line-past-64-kib"])
def test_a_head_past_64_kib_is_read_no_further_and_writes_no_line(tmp_path, lines, reply):
    # The reader keeps the head as sent, so a head of 100 lines of 64 KiB was a
    # copy of some 6.4 MiB per connection beside the email package's, under a 128 MB container limit. A head past 64 KiB
    # in all is read no further and refused as cut short, with no reply and no line; one line past 64 KiB is the base
    # handler's, which answers its fixed 431, and writes no line either.
    head = f"GET /{TOKEN} HTTP/1.1\r\n".encode() + b"".join(line + b"\r\n" for line in lines) + b"Host: x\r\n\r\n"
    got, log = _sent_then_closed(tmp_path, head)
    assert got.startswith(reply) and (reply or got == b""), got
    assert log == ""


@pytest.mark.parametrize("total", [65533, 65534, 65535, 65536, 65537])
def test_a_head_at_the_64_kib_boundary_leaves_the_next_request_readable(tmp_path, total):
    # The reader's count of a head was reset only once the next request
    # line had been read, so a whole head of 65536 or 65537 bytes left the count at the cap and the next request line
    # read as the end of the stream: one line, a 200 with no Connection: close, then a silent drop. The count now starts
    # again when a request ends, so either both requests write their lines, or the first one's reply closes the
    # connection and says so.
    field = b"X-A: " + b"a" * (total - 9) + b"\r\n"
    head = f"GET /{TOKEN} HTTP/1.1\r\n".encode() + field + b"\r\n"
    assert len(field) + 2 == total
    got, log = _sent_then_closed(tmp_path, head + SMUGGLED.encode())
    tokens = [json.loads(line)["token"] for line in log.splitlines()]
    told = b"\r\nConnection: close\r\n" in got
    assert (tokens == [TOKEN, "beefbeef-beef-beef-beef-beefbeefbeef"] and got.count(b"HTTP/1.1 200 ") == 2 and not told) or (
        tokens == [TOKEN] and got.count(b"HTTP/1.1 200 ") == 1 and told), (tokens, got)


@pytest.mark.parametrize("byte", [0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85], ids=["vt", "ff", "fs", "gs", "rs", "nel"])
def test_a_line_break_the_email_package_might_take_in_a_value_never_hides_a_length(tmp_path, byte):
    # The unconfirmed item 3: the framing decision rested on the email package reading each plain field line
    # as one field. If a Python's package split a value on one of these bytes, the Content-Length after it would be lost
    # and the body read as a next request. The framing is now taken from the head lines as sent, with the listener's own
    # match, so the body of this GET is read as its body on any Python, and its token is never recorded.
    head = f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\nX-A: a".encode() + bytes([byte]) + f"foo\r\nContent-Length: {len(SMUGGLED)}\r\n\r\n".encode()
    got, log = _sent_then_closed(tmp_path, head + SMUGGLED.encode())
    tokens = [json.loads(line)["token"] for line in log.splitlines()]
    assert tokens == [TOKEN] and got.count(b"HTTP/1.1 200 ") == 1, (tokens, got)


def test_a_head_past_the_cap_reads_no_body_and_closes_the_connection(tmp_path):
    # A request line of some 60 KiB and a head of some 6 KiB pass MAX_REQUEST together, so no byte of
    # the body is read (the read is max(0, ...) of a negative room), the request still writes its line, and the
    # connection is closed, so the declared body is never read as a next request.
    head = (f"POST /{TOKEN}/{'a' * 60000} HTTP/1.1\r\nHost: x\r\nX-B: {'b' * 6000}\r\nContent-Length: 3\r\n\r\nabc").encode()
    got, log = _sent_then_closed(tmp_path, head + SMUGGLED.encode())
    assert got.count(b"HTTP/1.1 200 ") == 1 and b"\r\nConnection: close\r\n" in got, got
    assert [json.loads(line)["token"] for line in log.splitlines()] == [TOKEN]


def test_the_reaper_shuts_a_late_socket_while_it_holds_the_deadlines_lock(tmp_path):
    # A handler that reads the mark must see every shut made before its read, so the reaper marks and
    # shuts under one hold of the lock. A stand-in socket past its deadline records whether the lock was held at its shut.
    import time

    oast = listener()
    server, log, port = served(oast, tmp_path)

    class Late:
        held = None

        def shutdown(self, how):
            Late.held = server._deadlines_lock.locked()

    late = Late()
    try:
        with server._deadlines_lock:
            server._deadlines[late] = time.monotonic() - 1
        until = time.monotonic() + 5
        while Late.held is None and time.monotonic() < until:
            time.sleep(0.01)
        server.unwatch(late)
    finally:
        server.shutdown()
        server.server_close()
    assert Late.held is True


def test_closing_the_server_shuts_every_watched_connection(tmp_path):
    # server_close ended the reaper while handlers still ran, so a request
    # finished after the close still wrote its line, and a trickling caller kept its handler past its deadline. The close
    # now marks and shuts every watched connection: the request finished after it writes no line, and the caller sees
    # its connection end at the close.
    import socket
    import time

    oast = listener()
    server, log, port = served(oast, tmp_path)
    conn = socket.create_connection(("127.0.0.1", port), timeout=3)
    try:
        conn.sendall(f"GET /{TOKEN} HTTP/1.1\r\nHost: x\r\n".encode())
        until = time.monotonic() + 5
        while not server._deadlines and time.monotonic() < until:
            time.sleep(0.01)
        server.shutdown()
        closed_at = time.monotonic()
        server.server_close()
        try:
            conn.sendall(b"\r\n")
        except OSError:
            pass  # the connection is already shut
        assert _read_to_end(conn) == b"" and time.monotonic() - closed_at < 2
        _ended(server)
    finally:
        conn.close()
        server.shutdown()
        server.server_close()
    assert log.getvalue() == ""


def test_the_raw_store_has_a_total_cap_past_which_lines_are_still_written_and_raw_bytes_are_not_kept(tmp_path, monkeypatch):
    # The raw store kept up to 64 KiB of each distinct request with no total. Past RAW_TOTAL_MAX the listener still
    # writes every line, with its hash, and keeps no more raw bytes: the line is the record, and the raw bytes were
    # never copied out (Knight seals the lines, not the store).
    import io
    import threading

    oast = listener()
    assert oast.RAW_TOTAL_MAX == 16 * 1024 * 1024
    monkeypatch.setattr(oast, "RAW_TOTAL_MAX", 60)
    server = oast._Server.__new__(oast._Server)
    server._lock, server._index, server._log = threading.Lock(), 0, io.StringIO()
    server._raw_dir = str(tmp_path / "raw")
    (tmp_path / "raw").mkdir()
    raws = [f"GET /n/{n} HTTP/1.1\r\n\r\n".encode() for n in range(3)]
    for raw in raws:
        server.write(oast.record(0, "GET", raw.split()[1], raw), raw)
    kept = sorted(p.name for p in (tmp_path / "raw").iterdir())
    assert kept == sorted(hashlib.sha256(r).hexdigest() for r in raws[:2])
    assert [r["index"] for r in parse.parse("callback_v1", server._log.getvalue().encode())] == [0, 1, 2]
