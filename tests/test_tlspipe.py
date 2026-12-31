"""Knight's https pipe (containers/smugglex/tlspipe.py), run in this process with this interpreter.

A tool that cannot check a certificate as Knight needs it checked speaks
plain http to the pipe on the loopback address, and the pipe speaks https to the target, the certificate checked first.
No test here needs Docker or either tool: a socket stands in for the tool and a small TLS server for the target. Each
test below failed before the pipe was written.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import ssl
import struct
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

import pytest
import imagescript
from tlsstandin import Authority, LabBundle, PlainHTTP

from knight import lab, parse, report, run

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/smugglex" / "tlspipe.py"
NAME = "edge.lab.test"
# A request that is wrong on purpose, as smugglex writes one: two framings, a byte that is no ASCII, a bare line feed.
ODD = b"POST / HTTP/1.1\r\nHost: edge.lab.test\r\nContent-Length: 6\r\nTransfer-Encoding:\x85chunked\r\nX: a\nb\r\n\r\n0\r\n\r\nG"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nX: \xff\x00\r\n\r\nok\n"


def _load():
    spec = importlib.util.spec_from_file_location("tlspipe_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash leaves it out, and the binding refuses a folder that holds one.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def authority(tmp_path):
    return Authority(tmp_path)


@pytest.fixture
def mod(authority, monkeypatch):
    loaded = _load()
    monkeypatch.setattr(loaded, "BUNDLE", str(authority.bundle))
    return loaded


class Target:
    """An https server on the loopback address that hands each connection whose handshake completed to `serve`, and keeps
    what it did not: `shaken` and `failed` count the handshakes, `raw` the connections. `before` runs on each
    connection before its handshake."""

    def __init__(self, context: ssl.SSLContext, serve: Callable[[ssl.SSLSocket, int], None],
                 before: Callable[[socket.socket], None] | None = None) -> None:
        self.context, self.serve, self.before = context, serve, before
        self.raw = self.shaken = self.failed = 0
        self.errors: list[BaseException] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.raw += 1
            threading.Thread(target=self._one, args=(conn, self.raw), daemon=True).start()

    def _one(self, conn: socket.socket, nth: int) -> None:
        conn.settimeout(10)
        try:
            if self.before is not None:
                self.before(conn)
            tls = self.context.wrap_socket(conn, server_side=True)
        except OSError:
            self.failed += 1
            conn.close()
            return
        self.shaken += 1
        try:
            self.serve(tls, nth)
        except OSError as exc:
            self.errors.append(exc)
        finally:
            tls.close()

    def close(self) -> None:
        # shutdown wakes the accept above on Linux; closing alone would leave it waiting.
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


@pytest.fixture
def world(mod):
    """target(context, serve) starts a target, and pipe(port) a started pipe to it: (pipe, its port). All end with the
    test, and a pipe that ended by an error of its own fails it."""
    made: list[Any] = []

    class World:
        @staticmethod
        def target(context, serve, before=None) -> Target:
            made.append(Target(context, serve, before))
            return made[-1]

        @staticmethod
        def pipe(port: int, name: str = NAME, address: str = "127.0.0.1") -> tuple[Any, int]:
            pipe = mod.Pipe(address, port, name)
            made.append(pipe)
            return pipe, pipe.start()

    yield World
    for each in reversed(made):
        each.stop() if hasattr(each, "stop") else each.close()
    assert [p.fault for p in made if getattr(p, "fault", None) == mod.PIPE_FAILED] == []


def dial(port: int) -> socket.socket:
    return socket.create_connection(("127.0.0.1", port), timeout=10)


def read_all(sock: socket.socket) -> bytes:
    data = b""
    while chunk := sock.recv(65536):
        data += chunk
    return data


def ends(sock: socket.socket) -> str:
    """How the peer ended a connection it sent nothing on: a reset or a quiet close."""
    try:
        return "closed" if sock.recv(1) == b"" else "sent"
    except ConnectionResetError:
        return "reset"
    except TimeoutError:
        return "hung"


def tries(port: int, request: bytes = ODD) -> str:
    """How a connection of the tool's that is to get no reply ends. A reset may meet it as it connects or as it writes,
    not only as it reads."""
    try:
        with dial(port) as tool:
            if request:
                tool.sendall(request)
            return ends(tool)
    except (ConnectionResetError, BrokenPipeError):
        return "reset"


def until(true: Callable[[], bool], seconds: float = 5.0) -> bool:
    end = time.monotonic() + seconds
    while not true():
        if time.monotonic() > end:
            return False
        time.sleep(0.005)
    return True


def reader(seen: list[bytes], reply: bytes = REPLY) -> Callable[[ssl.SSLSocket, int], None]:
    """A target that keeps the first bytes of each connection and answers `reply`."""
    def serve(tls: ssl.SSLSocket, _nth: int) -> None:
        seen.append(tls.recv(65536))
        tls.sendall(reply)
    return serve


# --- the certificate comes first ---------------------------------------------------------------------------------------


def test_the_bytes_of_a_call_go_both_ways_unchanged_once_the_certificate_passed(mod, authority, world):
    context, _ = authority.leaf(NAME)
    asked_for: list[Any] = []
    context.sni_callback = lambda sock, name, ctx: asked_for.append(name)
    seen: list[bytes] = []
    target = world.target(context, reader(seen))
    pipe, port = world.pipe(target.port)
    for _ in range(3):
        with dial(port) as tool:
            tool.sendall(ODD)
            assert read_all(tool) == REPLY
    assert seen == [ODD] * 3 and asked_for == [NAME] * 3
    # One connection in is one connection out, each with a handshake of its own.
    assert (target.raw, target.shaken) == (3, 3)
    pipe.stop()
    assert pipe.fault is None and not pipe.faulted.is_set()
    assert {k: v for k, v in pipe.counts.items() if v and k != "cut"} == {"connections": 3, "opened": 3}
    assert tuple(pipe.counts) == mod.COUNTS


@pytest.mark.parametrize("case, word", [
    ("other_name", "cert_name"), ("name_in_the_subject_alone", "cert_name"), ("expired", "cert_expired"),
    ("self_signed", "cert_untrusted"), ("unknown_authority", "cert_untrusted")])
def test_a_certificate_that_fails_its_check_ends_the_call_by_name_and_no_byte_of_a_request_is_sent(
        mod, authority, world, tmp_path, case, word):
    if case == "other_name":
        context, _ = authority.leaf("other.lab.test", "127.0.0.1")
    elif case == "name_in_the_subject_alone":
        context = subject_alone(authority, tmp_path)
    elif case == "expired":
        context, _ = authority.leaf(NAME, expired=True)
    elif case == "self_signed":
        context, _ = authority.leaf(NAME, self_signed=True)
    else:
        (tmp_path / "other").mkdir()
        context, _ = Authority(tmp_path / "other", "Another authority").leaf(NAME)
    seen: list[bytes] = []
    target = world.target(context, reader(seen))
    pipe, port = world.pipe(target.port)
    assert tries(port) == "reset"
    assert pipe.faulted.wait(5) and pipe.fault == word and word in mod.FAULTS
    # The call is over: the tool's next connection is refused, and the target hears no more of it.
    assert until(lambda: not answers(port))
    pipe.stop()
    # TLS 1.3 lets a server's side of the handshake end before it reads the client's refusal, so a target may count it
    # as made; what it never has is a byte of the request.
    assert until(lambda: target.failed + target.shaken == 1) and target.raw == 1
    assert [each for each in seen if each] == []
    assert pipe.counts["opened"] == 0 and pipe.counts["connections"] == 1


def answers(port: int) -> bool:
    """Whether anything listens at `port`: a listener nobody serves still takes a connection, or lets it wait."""
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
    except ConnectionRefusedError:
        return False
    except OSError:
        return True
    return True


def subject_alone(authority: Authority, folder: Path) -> ssl.SSLContext:
    """A leaf of the authority's that names NAME as its subject and lists another name."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key, now = ec.generate_private_key(ec.SECP256R1()), dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)]))
            .issuer_name(authority.cert.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(authority._key, hashes.SHA256()))
    pair = folder / "subject-alone.pem"
    pair.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pair)
    return context


def test_every_connection_is_checked_so_a_certificate_that_changes_mid_call_ends_it(authority, world):
    good, _ = authority.leaf(NAME)
    bad, _ = authority.leaf("other.lab.test")
    given: list[Any] = []

    def choose(sock, _name, _context):
        given.append(sock)
        sock.context = good if len(given) < 3 else bad

    good.sni_callback = choose
    seen: list[bytes] = []
    target = world.target(good, reader(seen))
    pipe, port = world.pipe(target.port)
    for _ in range(2):
        with dial(port) as tool:
            tool.sendall(ODD)
            assert read_all(tool) == REPLY
    assert tries(port) == "reset"
    assert pipe.faulted.wait(5) and pipe.fault == "cert_name"
    pipe.stop()
    assert [each for each in seen if each] == [ODD, ODD] and pipe.counts["opened"] == 2


def test_an_address_as_the_target_is_checked_as_an_address(authority, world):
    context, _ = authority.leaf("127.0.0.1")
    target = world.target(context, reader([]))
    _, port = world.pipe(target.port, name="127.0.0.1")
    with dial(port) as tool:
        tool.sendall(ODD)
        assert read_all(tool) == REPLY
    # The name is what is checked, never the address the pipe dialled.
    pipe, port = world.pipe(target.port)
    assert tries(port, b"") == "reset"
    assert pipe.faulted.wait(5) and pipe.fault == "cert_name"


def test_the_trust_list_is_the_pinned_bundle_alone_and_the_context_checks_both(mod, authority, world, monkeypatch, tmp_path):
    assert _load().BUNDLE == "/opt/knight/cacert.pem"
    context, _ = authority.leaf(NAME)
    target = world.target(context, reader([]))
    # The machine's store holds the authority, and the pinned bundle does not.
    monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
    monkeypatch.setenv("SSL_CERT_DIR", str(authority.bundle.parent))
    monkeypatch.setattr(mod, "BUNDLE", str(ROOT / "config" / "authorization" / "cacert.pem"))
    pipe, port = world.pipe(target.port)
    assert tries(port, b"") == "reset"
    assert pipe.faulted.wait(5) and pipe.fault == "cert_untrusted"
    made = mod.tls_context()
    assert made.verify_mode == ssl.CERT_REQUIRED and made.check_hostname is True
    assert made.hostname_checks_common_name is False and made.minimum_version == ssl.TLSVersion.TLSv1_2
    # A bundle that cannot be read ends the call before anything listens.
    monkeypatch.setattr(mod, "BUNDLE", str(tmp_path / "none.pem"))
    with pytest.raises(OSError):
        mod.Pipe("127.0.0.1", 443, NAME)


def test_on_the_lab_network_the_labs_bundle_is_trusted_and_its_name_constraint_holds(mod, monkeypatch, tmp_path):
    held = LabBundle(tmp_path)
    monkeypatch.setattr(mod, "BUNDLE", str(held.bundle))
    assert held.verdicts(mod.tls_context) == (None, 47)


def test_the_words_are_the_other_clients(mod):
    spec = importlib.util.spec_from_file_location("canary_plant_words", ROOT / "containers/canary" / "canary_plant.py")
    other = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(other)
    finally:
        sys.dont_write_bytecode = before
    assert mod.CERT_FAULTS == other.CERT_FAULTS
    assert mod.FAULTS == (*(w for w in other.TLS_FAULTS if w != "tls_failed"), mod.PIPE_FAILED)


# --- one connection at a time ------------------------------------------------------------------------------------------


def test_a_second_connection_while_one_is_open_is_reset_and_nothing_is_dialled_for_it(authority, world):
    context, _ = authority.leaf(NAME)
    go = threading.Event()
    seen: list[bytes] = []

    def serve(tls, _nth):
        seen.append(tls.recv(65536))
        go.wait(10)
        tls.sendall(REPLY)

    target = world.target(context, serve)
    pipe, port = world.pipe(target.port)
    with dial(port) as first:
        first.sendall(ODD)
        assert until(lambda: seen == [ODD])
        for _ in range(2):
            assert tries(port, b"GET /second HTTP/1.1\r\n\r\n") == "reset"
        go.set()
        assert read_all(first) == REPLY
    pipe.stop()
    assert target.raw == 1 and seen == [ODD]
    assert pipe.counts["second"] == 2 and pipe.counts["connections"] == 1 and pipe.fault is None


def test_a_second_connection_is_reset_while_the_first_still_shakes_hands(authority, world):
    context, _ = authority.leaf(NAME)
    go = threading.Event()
    seen: list[bytes] = []
    target = world.target(context, reader(seen), before=lambda conn: go.wait(10))
    pipe, port = world.pipe(target.port)
    with dial(port) as first:
        first.sendall(ODD)
        assert until(lambda: target.raw == 1)
        assert tries(port, b"") == "reset"
        go.set()
        assert read_all(first) == REPLY
    pipe.stop()
    assert target.raw == 1 and seen == [ODD] and pipe.counts["second"] == 1


def test_a_tool_that_hangs_up_and_comes_straight_back_is_never_taken_for_a_second(authority, world):
    context, _ = authority.leaf(NAME)

    def serve(tls, _nth):
        # It keeps the connection open, as a server that waits for the next request does.
        tls.recv(65536)
        tls.sendall(REPLY)
        tls.recv(65536)

    target = world.target(context, serve)
    pipe, port = world.pipe(target.port)
    for _ in range(60):
        with dial(port) as tool:
            tool.sendall(ODD)
            got = b""
            while len(got) < len(REPLY):
                got += tool.recv(65536)
            assert got == REPLY
    pipe.stop()
    assert pipe.counts["second"] == 0 and pipe.counts["opened"] == 60 == target.raw


def test_a_new_connection_seen_before_the_old_ones_end_is_still_no_second(mod, authority, world, monkeypatch):
    # The two events of the test above can fall between two looks, the new connection seen and the old one's end not yet.
    # This poll makes that so each time: once blind, it names the listener alone.
    real, blind = mod.select.poll, threading.Event()

    class Poll:
        def __init__(self):
            self.real = real()
            self.register = self.real.register

        def poll(self, most):
            while True:
                got = self.real.poll(20 if blind.is_set() else most)
                if not blind.is_set():
                    return got
                seen = [each for each in got if each[0] == pipe._listener.fileno()]
                if seen:
                    blind.clear()
                    return seen
                time.sleep(0.005)

    context, _ = authority.leaf(NAME)
    seen: list[bytes] = []

    def serve(tls, _nth):
        seen.append(tls.recv(65536))
        tls.sendall(REPLY)
        tls.recv(65536)

    target = world.target(context, serve)
    pipe, port = world.pipe(target.port)
    first = dial(port)
    first.sendall(ODD)
    assert first.recv(65536) == REPLY
    monkeypatch.setattr(mod.select, "poll", Poll)
    # The pipe is waiting in a poll of the old kind; one more byte brings it to the next look.
    blind.set()
    first.sendall(b"x")
    time.sleep(0.05)
    first.close()
    with dial(port) as tool:
        tool.sendall(ODD)
        assert tool.recv(65536) == REPLY
    pipe.stop()
    assert not blind.is_set() and pipe.counts["second"] == 0 and pipe.counts["opened"] == 2


# --- how a connection ends is passed on --------------------------------------------------------------------------------


def test_a_wait_that_runs_out_after_the_request_went_out_is_no_connection_left_before_it(mod):
    """That wait is the very sign of a hole. Failed before: over http each was counted as one the tool left before it had sent a thing."""
    heard: list[bytes] = []
    server = socket.create_server(("127.0.0.1", 0))

    def silent() -> None:
        conn, _ = server.accept()
        with conn:
            heard.append(conn.recv(65536))
            conn.recv(1)
    threading.Thread(target=silent, daemon=True).start()
    pipe = mod.Pipe("127.0.0.1", server.getsockname()[1], NAME, "http")
    with dial(pipe.start()) as tool:
        tool.sendall(ODD)
        assert until(lambda: heard == [ODD])
    assert until(lambda: pipe.counts["connections"] == pipe.counts["opened"] == 1)
    pipe.stop()
    server.close()
    assert {word: n for word, n in pipe.counts.items() if n} == {"connections": 1, "opened": 1}


def test_a_tool_that_left_before_the_handshake_was_done_sends_nothing_then_or_later(authority, world):
    context, _ = authority.leaf(NAME)
    go = threading.Event()
    seen: list[bytes] = []
    target = world.target(context, reader(seen), before=lambda conn: go.wait(10))
    pipe, port = world.pipe(target.port)
    tool = dial(port)
    tool.sendall(ODD)
    assert until(lambda: target.raw == 1)
    tool.close()
    assert until(lambda: pipe.counts["left"] == 1)
    go.set()
    assert until(lambda: target.failed + target.shaken == 1)
    assert [each for each in seen if each] == [] and pipe.counts["opened"] == 0
    # What it had written goes out on no later connection either.
    with dial(port) as tool:
        tool.sendall(b"GET /next HTTP/1.1\r\n\r\n")
        assert read_all(tool) == REPLY
    pipe.stop()
    assert [each for each in seen if each] == [b"GET /next HTTP/1.1\r\n\r\n"]


def test_a_target_that_cannot_be_reached_or_speaks_no_tls_resets_the_tool_at_once_and_the_call_goes_on(authority, world):
    with socket.create_server(("127.0.0.1", 0)) as closed:
        nobody = closed.getsockname()[1]
    pipe, port = world.pipe(nobody)
    for _ in range(2):
        start = time.monotonic()
        assert tries(port) == "reset" and time.monotonic() - start < 5
    pipe.stop()
    assert pipe.counts["refused"] == 2 and pipe.fault is None
    # An address no route leads to fails as the pipe dials, before there is anything to wait for.
    pipe, port = world.pipe(443, address="fe80::1")
    assert tries(port) == "reset"
    pipe.stop()
    assert pipe.counts["refused"] == 1 and pipe.counts["tls_failed"] == 0 and pipe.fault is None
    plain = PlainHTTP()
    try:
        pipe, port = world.pipe(plain.port)
        assert tries(port) == "reset"
        pipe.stop()
    finally:
        plain.close()
    assert pipe.counts["tls_failed"] == 1 and pipe.fault is None
    assert plain.read and all(b"Host" not in each and ODD[:4] not in each for each in plain.read)


def test_a_targets_close_reaches_the_tool_as_a_close_and_its_reset_as_a_reset(authority, world):
    context, _ = authority.leaf(NAME)

    def serve(tls, nth):
        tls.recv(65536)
        if nth == 1:
            tls.unwrap().close()
        elif nth == 2:
            tls.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        elif nth == 3:
            tls.sendall(REPLY[:9])
            # Closed without the TLS close message.
            tls.shutdown(socket.SHUT_RDWR)

    target = world.target(context, serve)
    pipe, port = world.pipe(target.port)
    ways = []
    for _ in range(2):
        with dial(port) as tool:
            tool.sendall(ODD)
            ways.append(ends(tool))
    assert ways == ["closed", "reset"]
    with dial(port) as tool:
        tool.sendall(ODD)
        assert read_all(tool) == REPLY[:9]
    pipe.stop()
    assert pipe.counts["opened"] == 3 and pipe.counts["cut"] == 1


def test_a_part_of_a_reply_reaches_the_tool_before_the_rest_is_sent_and_a_silence_is_never_ended(authority, world):
    context, _ = authority.leaf(NAME)
    go = threading.Event()

    def serve(tls, _nth):
        tls.recv(65536)
        tls.sendall(REPLY[:20])
        go.wait(10)
        tls.sendall(REPLY[20:])

    target = world.target(context, serve)
    _, port = world.pipe(target.port)
    with dial(port) as tool:
        tool.sendall(ODD)
        assert tool.recv(65536) == REPLY[:20]
        tool.settimeout(0.5)
        assert ends(tool) == "hung"
        tool.settimeout(10)
        go.set()
        assert read_all(tool) == REPLY[20:]


def test_more_than_the_pipe_holds_goes_through_whole_at_the_slower_sides_pace(mod, authority, world, monkeypatch):
    monkeypatch.setattr(mod, "HELD", 65536)
    context, _ = authority.leaf(NAME)
    up, down = os.urandom(3_000_000), os.urandom(5_000_000)
    seen: list[bytes] = []

    def serve(tls, _nth):
        got = bytearray()
        while len(got) < len(up):
            got += tls.recv(65536)
        seen.append(bytes(got))
        tls.sendall(down)

    target = world.target(context, serve)
    pipe, port = world.pipe(target.port)
    with dial(port) as tool:
        tool.sendall(up)
        time.sleep(0.3)
        assert read_all(tool) == down
    assert seen == [up]
    pipe.stop()
    assert pipe.fault is None


def test_a_reply_sent_before_the_whole_request_was_read_still_reaches_the_tool(authority, world):
    context, _ = authority.leaf(NAME)

    def serve(tls, _nth):
        tls.recv(65536)
        tls.sendall(REPLY)
        tls.unwrap()

    target = world.target(context, serve)
    _, port = world.pipe(target.port)
    with dial(port) as tool:
        tool.sendall(ODD)
        got = tool.recv(65536)
        assert got == REPLY


# --- the pipe itself ---------------------------------------------------------------------------------------------------


def test_the_pipe_listens_on_the_loopback_address_alone_and_stops_whatever_it_is_doing(authority, world):
    context, _ = authority.leaf(NAME)
    go = threading.Event()
    target = world.target(context, lambda tls, _nth: go.wait(10), before=None)
    slow = world.target(context, lambda tls, _nth: None, before=lambda conn: go.wait(10))
    idle, _ = world.pipe(target.port)
    assert idle._listener.getsockname()[0] == "127.0.0.1"
    busy, port = world.pipe(target.port)
    shaking, other = world.pipe(slow.port)
    with dial(port) as tool, dial(other) as early:
        tool.sendall(ODD)
        assert until(lambda: busy.counts["opened"] == 1 and slow.raw == 1)
        for pipe in (idle, busy, shaking):
            start = time.monotonic()
            pipe.stop()
            pipe.stop()
            assert time.monotonic() - start < 2 and pipe.fault is None
        assert ends(tool) == "reset" and ends(early) == "reset"
    go.set()


def test_an_error_of_the_pipes_own_ends_the_call_and_never_leaves_the_tool_waiting(mod, authority, monkeypatch):
    context, _ = authority.leaf(NAME)
    target = Target(context, reader([]))
    pipe = mod.Pipe("127.0.0.1", target.port, NAME)

    def broken(*_args):
        raise RuntimeError("a fault of the pipe's own")

    monkeypatch.setattr(pipe, "_copy", broken)
    port = pipe.start()
    assert tries(port) == "reset"
    assert pipe.faulted.wait(5) and pipe.fault == "pipe_failed" and until(lambda: not answers(port))
    pipe.stop()
    target.close()


@pytest.mark.parametrize("address, port, name", [
    ("edge.lab.test", 443, NAME), ("10.0.0.01", 443, NAME), ("fe80::1%eth0", 443, NAME), ("[::1]", 443, NAME), ("", 443, NAME),
    ("10.0.0.1", 0, NAME), ("10.0.0.1", 65536, NAME), ("10.0.0.1", "443", NAME), ("10.0.0.1", True, NAME),
    ("10.0.0.1", 443, ""), ("10.0.0.1", 443, "*.lab.test"), ("10.0.0.1", 443, "edge.lab.test."), ("10.0.0.1", 443, "édge.lab.test"),
    ("10.0.0.1", 443, "edge.lab.test:443"), ("10.0.0.1", 443, "[::1]"), ("10.0.0.1", 443, "10.0.0.1.2"),
    ("10.0.0.1", 443, "edge\x00.lab.test"), ("10.0.0.1", 443, "-x.test"), ("10.0.0.1", 443, "a" * 64 + ".test")])
def test_a_value_out_of_form_is_refused_in_fixed_words(mod, address, port, name):
    with pytest.raises(mod.Refused) as caught:
        mod.Pipe(address, port, name)
    assert str(caught.value) in ("the address is not an IP address", "the port is not a whole number from 1 to 65535",
                                 "the target is not a host name or an IP address")


def test_a_name_is_checked_in_lower_case_and_an_address_in_its_short_form(mod):
    assert mod._name("Edge.LAB.test") == NAME and mod._name("fd00:0:0::17") == "fd00::17" and mod._name("10.0.0.1") == "10.0.0.1"
    assert mod.Pipe("fd00:0:0::17", 443, NAME)._to == ("fd00::17", 443)


# --- the two images ----------------------------------------------------------------------------------------------------


def test_both_images_hold_the_one_pipe_and_the_pinned_list_and_each_entry_point_reads_it():
    # Two copies, so that check_tool_trust, which reads a folder's own files alone, reads the pipe in both.
    assert (ROOT / "containers/wcvs" / "tlspipe.py").read_bytes() == SCRIPT.read_bytes()
    for folder, entry in (("smugglex", "smuggle.py"), ("wcvs", "cache.py")):
        lines = (ROOT / "containers" / folder / "Dockerfile").read_text(encoding="utf-8").splitlines()
        assert "COPY --chmod=0555 tlspipe.py /opt/knight/tlspipe.py" in lines, folder
        assert "COPY cacert.pem /opt/knight/cacert.pem" in lines and folder in lab.BUNDLE_BUILDS, folder
        # smugglex speaks through the pipe, and the cache scanner's own proxy takes the pipe's context for the one dial it makes.
        text = (ROOT / "containers" / folder / entry).read_text(encoding="utf-8")
        assert "\nimport tlspipe\n" in text and ("tlspipe.Pipe(" if folder == "smugglex" else "tlspipe.tls_context()") in text, folder


def test_the_parser_holds_the_words_the_wrappers_end_a_call_with(mod):
    wrapper = imagescript.load(SCRIPT.with_name("smuggle.py"), "tlspipe", "visitor")
    assert parse.SCAN_FAULTS == (*mod.FAULTS, *wrapper.visitor.FAULTS) and set(run.SCAN_REFUSED) == set(parse.SCAN_FAULTS)
    assert wrapper.TROUBLE == parse.SMUGGLEX_TROUBLE and set(wrapper.TROUBLE) < set(mod.COUNTS)
    assert wrapper.RUN_KEY == parse.SCAN_RUN_KEY and set(report.PIPE_SAID) == set(wrapper.TROUBLE)
    # Every count that is no plain connection is one of them.
    assert set(mod.COUNTS) - set(wrapper.TROUBLE) == {"connections", "opened"}
